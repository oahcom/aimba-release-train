#!/usr/bin/env python3
"""Unit tests for ART-PR4 trusted fail-closed priority:p0-hotfix fast-track."""
from __future__ import annotations

import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from scripts.ci import pr_owner_gate as sp
from scripts.ci import owner_gate_state as gh_helpers
from scripts.ci import pr_owner_gate as gate
from scripts.ci import release_train_selection as sel

REPO = "oahcom/AiMemoryBrainArchitecture"
BRANCH = "release/2026-12-15"
TRUSTED = frozenset({"oahcom", "oahcom0831-design"})


def _sha(n: int) -> str:
    return f"{n:040x}"


def _make_pr(
    number: int,
    *,
    head_sha: str | None = None,
    labels: list[str] | None = None,
    is_draft: bool = False,
    mergeable: Any = "MERGEABLE",
    merge_state: str = "CLEAN",
) -> dict[str, Any]:
    return {
        "number": number, "title": f"PR #{number}", "body": "", "state": "OPEN",
        "createdAt": "2026-12-15T01:00:00Z", "baseRefName": BRANCH, "baseRefOid": "b" * 40,
        "headRefName": f"feat/pr-{number}", "headRefOid": head_sha or _sha(number),
        "isDraft": is_draft, "isCrossRepository": False, "author": {"login": "contrib"},
        "labels": [{"name": lb} for lb in (labels or [])],
        "mergeable": mergeable, "mergeable_state": merge_state, "mergeStateStatus": merge_state,
    }


def _make_cand(number: int, created_at: str, labels: list[str] | None = None) -> sel.CandidatePR:
    return sel.CandidatePR(
        number=number, title=f"PR #{number}", head_sha=_sha(number), created_at=created_at,
        is_draft=False, labels=list(labels or []),
        checks={c: "success" for c in sel.REQUIRED_CHECKS}, base_branch=BRANCH,
    )


def _ev(label: str, actor: str, event: str = "labeled") -> dict[str, Any]:
    return {"event": event, "label": {"name": label}, "actor": {"login": actor}}


class TestVerifyTrustedP0HotfixActor(unittest.TestCase):
    def test_trusted_and_untrusted_and_missing_event(self) -> None:
        calls: list[tuple[str, int, int]] = []

        def _fetch(repo: str, pr_num: int, page: int) -> list[dict[str, Any]]:
            calls.append((repo, pr_num, page))
            return [_ev("PRIORITY:P0-HOTFIX", "OahCom")]

        self.assertEqual(
            gh_helpers.verify_trusted_p0_hotfix_actor(REPO, 999, trusted_logins=TRUSTED, fetch_events_fn=_fetch),
            (True, "p0_hotfix_verified"),
        )
        self.assertEqual(calls, [(REPO, 999, 1)])
        self.assertEqual(
            gh_helpers.verify_trusted_p0_hotfix_actor(
                REPO, 999, trusted_logins=TRUSTED,
                fetch_events_fn=lambda _r, _n, _p: [_ev(gh_helpers.P0_HOTFIX_LABEL, "random-user")],
            ),
            (False, "p0_hotfix_denied_untrusted_actor"),
        )
        self.assertEqual(
            gh_helpers.verify_trusted_p0_hotfix_actor(
                REPO, 999, trusted_logins=TRUSTED,
                fetch_events_fn=lambda _r, _n, _p: [_ev("ready-for-release", "oahcom")],
            ),
            (False, "p0_hotfix_denied_missing_event"),
        )

    def test_last_labeled_event_semantics(self) -> None:
        lbl = gh_helpers.P0_HOTFIX_LABEL
        ev_deny = [_ev(lbl, "oahcom"), _ev(lbl, "oahcom", "unlabeled"), _ev(lbl, "untrusted")]
        self.assertEqual(
            gh_helpers.verify_trusted_p0_hotfix_actor(REPO, 1001, trusted_logins=TRUSTED, fetch_events_fn=lambda *_: ev_deny),
            (False, "p0_hotfix_denied_untrusted_actor"),
        )
        ev_allow = [_ev(lbl, "untrusted"), _ev(lbl, "oahcom", "unlabeled"), _ev(lbl, "oahcom0831-design")]
        self.assertEqual(
            gh_helpers.verify_trusted_p0_hotfix_actor(REPO, 1002, trusted_logins=TRUSTED, fetch_events_fn=lambda *_: ev_allow),
            (True, "p0_hotfix_verified"),
        )

    def test_pagination_limit_and_short_page_stop(self) -> None:
        pages_full: list[int] = []

        def _full(_r: str, _n: int, page: int) -> list[dict[str, Any]]:
            pages_full.append(page)
            return [_ev(gh_helpers.P0_HOTFIX_LABEL, "oahcom")] * 100

        self.assertEqual(
            gh_helpers.verify_trusted_p0_hotfix_actor(REPO, 1004, trusted_logins=TRUSTED, fetch_events_fn=_full, max_pages=3),
            (False, "p0_hotfix_denied_pagination_limit"),
        )
        self.assertEqual(pages_full, [1, 2, 3])

        pages_short: list[int] = []

        def _paged(_r: str, _n: int, page: int) -> list[dict[str, Any]]:
            pages_short.append(page)
            return [{"event": "committed"}] * 100 if page == 1 else [_ev(gh_helpers.P0_HOTFIX_LABEL, "oahcom")]

        self.assertEqual(
            gh_helpers.verify_trusted_p0_hotfix_actor(REPO, 1005, trusted_logins=TRUSTED, fetch_events_fn=_paged, max_pages=10),
            (True, "p0_hotfix_verified"),
        )
        self.assertEqual(pages_short, [1, 2])

    def test_api_error_and_invalid_json_fail_closed(self) -> None:
        self.assertEqual(
            gh_helpers.verify_trusted_p0_hotfix_actor(
                REPO, 1006, trusted_logins=TRUSTED,
                fetch_events_fn=lambda *_: (_ for _ in ()).throw(TimeoutError("timeout")),
            ),
            (False, "p0_hotfix_denied_api_error"),
        )
        self.assertEqual(
            gh_helpers.verify_trusted_p0_hotfix_actor(REPO, 1007, trusted_logins=TRUSTED, fetch_events_fn=lambda *_: "{bad"),
            (False, "p0_hotfix_denied_api_error"),
        )
        self.assertEqual(
            gh_helpers.verify_trusted_p0_hotfix_actor(REPO, 1008, trusted_logins=TRUSTED, fetch_events_fn=lambda *_: {"k": 1}),
            (False, "p0_hotfix_denied_api_error"),
        )
        fail_proc = subprocess.CompletedProcess(["gh"], 1, stdout="", stderr="502")
        with mock.patch.object(gh_helpers.subprocess, "run", return_value=fail_proc):
            self.assertEqual(
                gh_helpers.verify_trusted_p0_hotfix_actor(REPO, 1009, trusted_logins=TRUSTED),
                (False, "p0_hotfix_denied_api_error"),
            )
        bad_proc = subprocess.CompletedProcess(["gh"], 0, stdout="not-json", stderr="")
        with mock.patch.object(gh_helpers.subprocess, "run", return_value=bad_proc):
            self.assertEqual(
                gh_helpers.verify_trusted_p0_hotfix_actor(REPO, 1010, trusted_logins=TRUSTED),
                (False, "p0_hotfix_denied_api_error"),
            )


class TestP0HotfixPriorityAndSelection(unittest.TestCase):
    def test_trusted_p0_hotfix_jumps_ahead_of_160_prs_and_in_flight_run1(self) -> None:
        in_flight_head = _sha(3901)
        prs = [_make_pr(3900 + i, labels=["ready-for-release"] if i < 20 else []) for i in range(165)]
        prs[1] = _make_pr(3901, head_sha=in_flight_head, labels=["ready-for-release"])
        prs.append(_make_pr(9999, labels=[sp.P0_HOTFIX_LABEL]))
        fetched: list[int] = []

        def _verifier(repo: str, pr_num: int, label: str, logins: frozenset[str]) -> tuple[bool, str]:
            def _fetch(_r: str, n: int, _p: int) -> list[dict[str, Any]]:
                fetched.append(n)
                return [_ev(sp.P0_HOTFIX_LABEL, "oahcom")]
            return gh_helpers.verify_trusted_p0_hotfix_actor(repo, pr_num, label=label, trusted_logins=logins, fetch_events_fn=_fetch)

        with tempfile.TemporaryDirectory() as td:
            ap = Path(td) / "attempts.json"
            ap.write_text(json.dumps({f"{REPO.lower()}#3901": [{"run": 1, "head": in_flight_head}]}), encoding="utf-8")
            ordered = sp.sort_eligible_prs_for_owner_gate(prs, repo=REPO, trusted_logins=TRUSTED, attempt_state_path=ap, hotfix_verifier_fn=_verifier)

        self.assertEqual((ordered[0]["number"], ordered[1]["number"]), (9999, 3901))
        self.assertEqual(fetched, [9999])

        cands = [_make_cand(3900 + i, f"2026-12-01T00:{i // 60:02d}:{i % 60:02d}Z") for i in range(165)]
        cands.append(_make_cand(9999, "2026-12-15T23:59:59Z", [sp.P0_HOTFIX_LABEL]))
        elig, skipped = sel.select_eligible_prs(cands, require_review_evidence=False, require_linked_issue=False, trusted_hotfix_prs=frozenset({9999}))
        self.assertEqual(skipped, [])
        self.assertEqual((elig[0].number, elig[1].number), (9999, 3900))
        elig_def, _ = sel.select_eligible_prs(cands, require_review_evidence=False, require_linked_issue=False)
        self.assertEqual((elig_def[0].number, elig_def[-1].number), (3900, 9999))

    def test_untrusted_and_api_failures_fail_closed_with_stderr(self) -> None:
        prs = [_make_pr(10, labels=["ready-for-release"]), _make_pr(20, labels=[sp.P0_HOTFIX_LABEL]),
               _make_pr(30, labels=[sp.P0_HOTFIX_LABEL]), _make_pr(40, labels=[sp.P0_HOTFIX_LABEL])]

        def _verifier(repo: str, n: int, label: str, logins: frozenset[str]) -> tuple[bool, str]:
            if n == 20:
                fn = lambda *_: [_ev(label, "attacker")]
                mp = 10
            elif n == 30:
                fn = lambda *_: (_ for _ in ()).throw(RuntimeError("api down"))
                mp = 10
            else:
                fn = lambda *_: [_ev(label, "oahcom")] * 100
                mp = 2
            return gh_helpers.verify_trusted_p0_hotfix_actor(repo, n, label=label, trusted_logins=logins, fetch_events_fn=fn, max_pages=mp)

        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            ordered = sp.sort_eligible_prs_for_owner_gate(prs, repo=REPO, trusted_logins=TRUSTED, hotfix_verifier_fn=_verifier)

        self.assertEqual([p["number"] for p in ordered], [10, 20, 30, 40])
        err = buf.getvalue()
        self.assertIn(f"[priority] p0_hotfix_denied_untrusted_actor repo={REPO} pr=#20", err)
        self.assertIn(f"[priority] p0_hotfix_denied_api_error repo={REPO} pr=#30", err)
        self.assertIn(f"[priority] p0_hotfix_denied_pagination_limit repo={REPO} pr=#40", err)

    def test_draft_blocked_conflicted_and_160_unlabelled_make_zero_api_calls(self) -> None:
        calls: list[int] = []

        def _verifier(_r: str, n: int, _l: str, _t: frozenset[str]) -> tuple[bool, str]:
            calls.append(n)
            return True, "p0_hotfix_verified"

        k_draft = sp.pr_scan_priority_key(_make_pr(501, labels=[sp.P0_HOTFIX_LABEL], is_draft=True), repo=REPO, trusted_logins=TRUSTED, hotfix_verifier_fn=_verifier)
        k_block = sp.pr_scan_priority_key(_make_pr(502, labels=[sp.P0_HOTFIX_LABEL, sel.BLOCKING_LABELS[0]]), repo=REPO, trusted_logins=TRUSTED, hotfix_verifier_fn=_verifier)
        k_conf = sp.pr_scan_priority_key(_make_pr(503, labels=[sp.P0_HOTFIX_LABEL], mergeable="CONFLICTING", merge_state="DIRTY"), repo=REPO, trusted_logins=TRUSTED, hotfix_verifier_fn=_verifier)
        self.assertNotEqual(k_draft[0], sp.TIER_P0_HOTFIX)
        self.assertEqual(k_block[0], sp.TIER_BLOCKED_OR_CONFLICTED)
        self.assertEqual(k_conf[0], sp.TIER_BLOCKED_OR_CONFLICTED)

        ordered = sp.sort_eligible_prs_for_owner_gate([_make_pr(1000 + i) for i in range(160)], repo=REPO, trusted_logins=TRUSTED, hotfix_verifier_fn=_verifier)
        self.assertEqual(len(ordered), 160)
        self.assertEqual(calls, [])

        hotfix_pr = _make_pr(777, labels=[sp.P0_HOTFIX_LABEL])
        self.assertEqual(sp.pr_scan_priority_key(hotfix_pr, repo=REPO, trusted_logins=TRUSTED, hotfix_verifier_fn=None), (sp.TIER_REGULAR, 777))
        self.assertEqual(sp.pr_scan_priority_key(hotfix_pr, repo=REPO, trusted_logins=TRUSTED, hotfix_verifier_fn=_verifier, hotfix_enabled=False), (sp.TIER_REGULAR, 777))
        self.assertEqual(calls, [])

    def test_owner_gate_scan_wires_memoized_p0_hotfix_verifier(self) -> None:
        prs = [_make_pr(3000 + i, labels=["ready-for-release"]) for i in range(5)]
        prs.append(_make_pr(9001, labels=[sp.P0_HOTFIX_LABEL]))
        dispatched: list[int] = []
        v_calls: list[int] = []

        def _fake_verify(repo: str, pr_num: int, *, label: str = sp.P0_HOTFIX_LABEL, trusted_logins: frozenset[str]) -> tuple[bool, str]:
            v_calls.append(pr_num)
            return True, "p0_hotfix_verified"

        with mock.patch.object(gate, "verify_trusted_p0_hotfix_actor", side_effect=_fake_verify):
            actions = gate.scan_release_prs_for_owner_gate(
                REPO, active_release_branch=BRANCH, trusted_logins=list(TRUSTED),
                max_prs_per_cycle=2, max_concurrent_prs=1,
                list_prs_fn=lambda _r, _b: list(prs), get_comments_fn=lambda _r, _n: [],
                run_owner_review_fn=lambda _r, pr, **_k: (dispatched.append(int(pr["number"])), gate.OwnerReviewOutcome("passed", "ok"))[1],
                post_comment_fn=lambda *_a: None, rerun_pr_gate_fn=lambda *_a, **_k: 0,
            )

        self.assertEqual([a.pr_number for a in actions], [9001, 3000])
        self.assertEqual(dispatched, [9001, 3000])
        self.assertEqual(v_calls, [9001])

    def test_pr_scan_priority_and_sort_propagate_cancel_and_rate_limit(self) -> None:
        from scripts.ci.gh_transient_retry import RateLimitExceededError
        from scripts.ci.release_train_signal_guard import RunCancelledError

        hotfix_pr = _make_pr(8001, labels=[sp.P0_HOTFIX_LABEL])
        regular_pr = _make_pr(8000, labels=["ready-for-release"])

        def _raise_cancel(*_a: object) -> tuple[bool, str]:
            raise RunCancelledError("sigterm")

        def _raise_rate_limit(*_a: object) -> tuple[bool, str]:
            raise RateLimitExceededError("rate limited")

        def _raise_runtime(*_a: object) -> tuple[bool, str]:
            raise RuntimeError("transient 500")

        with self.assertRaises(RunCancelledError):
            sp.pr_scan_priority_key(hotfix_pr, repo=REPO, trusted_logins=TRUSTED, hotfix_verifier_fn=_raise_cancel)
        with self.assertRaises(RateLimitExceededError):
            sp.pr_scan_priority_key(hotfix_pr, repo=REPO, trusted_logins=TRUSTED, hotfix_verifier_fn=_raise_rate_limit)
        with self.assertRaises(RunCancelledError):
            sp.sort_eligible_prs_for_owner_gate([regular_pr, hotfix_pr], repo=REPO, trusted_logins=TRUSTED, hotfix_verifier_fn=_raise_cancel)
        with self.assertRaises(RateLimitExceededError):
            sp.sort_eligible_prs_for_owner_gate([regular_pr, hotfix_pr], repo=REPO, trusted_logins=TRUSTED, hotfix_verifier_fn=_raise_rate_limit)

        self.assertEqual(
            sp.pr_scan_priority_key(hotfix_pr, repo=REPO, trusted_logins=TRUSTED, hotfix_verifier_fn=_raise_runtime),
            (sp.TIER_REGULAR, 8001),
        )
        ordered = sp.sort_eligible_prs_for_owner_gate([hotfix_pr, regular_pr], repo=REPO, trusted_logins=TRUSTED, hotfix_verifier_fn=_raise_runtime)
        self.assertEqual([int(p["number"]) for p in ordered], [8000, 8001])


if __name__ == "__main__":
    unittest.main()

"""Regression tests for P0-1 atomic staging sync and P0-2 baseline-only Owner review contract."""
from __future__ import annotations

import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
from unittest import mock

from scripts.ci import release_approval as ra
from scripts.ci import release_train_owner_gate as gate
from scripts.ci.release_train_selection import CandidatePR

OWNERS_CFG_MINIMAL: Dict[str, Any] = {
    "schema_version": 1,
    "chief_owner": "A",
    "owners": {
        "A": {
            "role": "Chief Release Owner",
            "prompt_path": "prompts/owner-a.md",
            "is_chief_owner": True,
            "path_prefixes": ["scripts/"],
        },
        "B": {
            "role": "Domain Model Architect",
            "prompt_path": "prompts/owner-b.md",
            "is_chief_owner": False,
            "path_prefixes": ["crates/memory-domain/"],
        },
    },
}


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(["git", *args], cwd=str(cwd), text=True, capture_output=True, check=True)
    return proc.stdout.strip()


class _FakeGH:
    """Minimal GitHubCLI double backed by a real local bare origin and working clone."""

    def __init__(self, bare: Path, *, issue_comments_fn: Optional[Callable[[], List[Dict[str, Any]]]] = None) -> None:
        self.bare = bare
        self.ejected_calls: List[Tuple[int, str]] = []
        self.issue_comments_fn = issue_comments_fn

    def _run(self, args: Sequence[str], *, cwd: Optional[str] = None, env: Optional[Dict[str, str]] = None, timeout: Optional[int] = 120) -> str:
        proc = subprocess.run(list(args), cwd=cwd, env=env, text=True, capture_output=True, timeout=timeout, check=True)
        return proc.stdout

    def _git_remote(self, subargs: Sequence[str], *, cwd: Optional[str] = None, timeout: Optional[int] = 120) -> str:
        return self._run(["git", *subargs], cwd=cwd, timeout=timeout)

    def _run_with_transient_retry(self, args: Sequence[str], **_kwargs: Any) -> str:
        if args[:2] == ["gh", "api"] and self.issue_comments_fn is not None:
            return json.dumps(self.issue_comments_fn())
        raise AssertionError(f"Unexpected gh api call: {args!r}")

    def eject_pr(self, pr_number: int, reason: str) -> None:
        self.ejected_calls.append((pr_number, reason))

    def get_check_runs(self, _sha: str) -> List[Dict[str, Any]]:
        return []


def _setup_fixture_repo(root: Path) -> Dict[str, Any]:
    """Create bare origin + working clone with main, integrated PR #100, and candidate PRs #101/#102."""
    bare = root / "origin.git"
    work = root / "work"
    _git(root, "init", "--bare", str(bare))
    _git(root, "clone", str(bare), str(work))
    _git(work, "config", "user.name", "tester")
    _git(work, "config", "user.email", "tester@example.com")
    _git(work, "checkout", "-b", "main")

    (work / "scripts" / "ci" / "config").mkdir(parents=True, exist_ok=True)
    (work / "prompts").mkdir(parents=True, exist_ok=True)
    (work / "crates" / "memory-domain").mkdir(parents=True, exist_ok=True)
    (work / "scripts" / "ci" / "config" / "release-owners.json").write_text(
        json.dumps(OWNERS_CFG_MINIMAL, indent=2), encoding="utf-8"
    )
    (work / "prompts" / "owner-a.md").write_text("# Owner A baseline\n", encoding="utf-8")
    (work / "prompts" / "owner-b.md").write_text("# Owner B baseline\n", encoding="utf-8")
    (work / "crates" / "memory-domain" / "lib.rs").write_text("pub fn base() -> i32 { 1 }\n", encoding="utf-8")
    _git(work, "add", ".")
    _git(work, "commit", "-m", "chore: initial main")
    main_sha = _git(work, "rev-parse", "HEAD")
    _git(work, "push", "origin", "main")

    # Integrated PR #100 on integration_base_sha
    (work / "crates" / "memory-domain" / "integrated.rs").write_text("pub fn integrated() -> i32 { 100 }\n", encoding="utf-8")
    _git(work, "add", ".")
    _git(work, "commit", "-m", "feat: integrated change (#100)")
    integration_base_sha = _git(work, "rev-parse", "HEAD")

    # Candidate PR #101 branch (pr-101)
    _git(work, "checkout", "-b", "pr-101", integration_base_sha)
    (work / "crates" / "memory-domain" / "cand101.rs").write_text("pub fn cand101() -> i32 { 101 }\n", encoding="utf-8")
    _git(work, "add", ".")
    _git(work, "commit", "-m", "feat: candidate 101")
    pr101_sha = _git(work, "rev-parse", "HEAD")

    # Candidate PR #102 branch (pr-102)
    _git(work, "checkout", "-b", "pr-102", integration_base_sha)
    (work / "crates" / "memory-domain" / "cand102.rs").write_text("pub fn cand102() -> i32 { 102 }\n", encoding="utf-8")
    _git(work, "add", ".")
    _git(work, "commit", "-m", "feat: candidate 102")
    pr102_sha = _git(work, "rev-parse", "HEAD")

    # Conflicting PR #103 branch (modifies integrated.rs differently from pr-101)
    _git(work, "checkout", "-b", "pr-103", main_sha)
    (work / "crates" / "memory-domain" / "integrated.rs").write_text("pub fn integrated() -> i32 { 999 }\n", encoding="utf-8")
    _git(work, "add", ".")
    _git(work, "commit", "-m", "feat: conflicting 103")
    pr103_sha = _git(work, "rev-parse", "HEAD")

    staging_branch = "release-staging/2026-12-09"
    _git(work, "checkout", "-B", staging_branch, integration_base_sha)

    session_db = root / "sessions.sqlite3"
    session_db.write_bytes(b"placeholder")

    return {
        "bare": bare,
        "work": work,
        "main_sha": main_sha,
        "integration_base_sha": integration_base_sha,
        "staging_branch": staging_branch,
        "today_branch": "release/2026-12-09",
        "session_db": str(session_db),
        "pr100": CandidatePR(number=100, title="integrated 100", head_sha=integration_base_sha, base_branch="release/2026-12-09", created_at="2026-12-09T00:00:00Z", is_draft=False, labels=[]),
        "pr101": CandidatePR(number=101, title="cand 101", head_sha=pr101_sha, base_branch="release/2026-12-09", created_at="2026-12-09T00:00:00Z", is_draft=False, labels=[]),
        "pr102": CandidatePR(number=102, title="cand 102", head_sha=pr102_sha, base_branch="release/2026-12-09", created_at="2026-12-09T00:00:00Z", is_draft=False, labels=[]),
        "pr103": CandidatePR(number=103, title="conflict 103", head_sha=pr103_sha, base_branch="release/2026-12-09", created_at="2026-12-09T00:00:00Z", is_draft=False, labels=[]),
    }


def _approval_text(owner: str, sha: str, sid: str, verdict: str = "APPROVE", rejected_prs: str = "none") -> str:
    q_lines = "\n".join(
        f"- Q{i}: Verified raw diff, tests, and invariants for owner {owner} on {sha[:12]}."
        for i in range(1, 12)
    )
    return (
        f"{q_lines}\n\n"
        "AIMBA_RELEASE_APPROVAL:\n"
        f"owner: {owner}\n"
        f"release_sha: {sha}\n"
        f"session_id: {sid}\n"
        f"verdict: {verdict}\n"
        f"rejected_prs: {rejected_prs}\n"
        "summary: Verified domain invariants in crates/memory-domain/lib.rs with zero regressions.\n"
    )


class ReleaseOwnerGateSyncTests(unittest.TestCase):
    def test_category1_approve_and_baseline_only_prompt_compatibility(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _setup_fixture_repo(Path(td))
            work: Path = fx["work"]
            # Default baseline_only=False stays byte-for-byte compatible with omitted kwarg
            p_default = ra.build_owner_review_prompt(
                work, "B", OWNERS_CFG_MINIMAL,
                release_branch=fx["staging_branch"], release_sha=fx["integration_base_sha"],
                pr_numbers=[100], changed_files=["crates/memory-domain/integrated.rs"],
                diff_summary="1 file changed", trusted_ref=fx["main_sha"],
            )
            p_false = ra.build_owner_review_prompt(
                work, "B", OWNERS_CFG_MINIMAL,
                release_branch=fx["staging_branch"], release_sha=fx["integration_base_sha"],
                pr_numbers=[100], changed_files=["crates/memory-domain/integrated.rs"],
                diff_summary="1 file changed", trusted_ref=fx["main_sha"], baseline_only=False,
            )
            p_true = ra.build_owner_review_prompt(
                work, "B", OWNERS_CFG_MINIMAL,
                release_branch=fx["staging_branch"], release_sha=fx["integration_base_sha"],
                pr_numbers=[100], changed_files=["crates/memory-domain/integrated.rs"],
                diff_summary="1 file changed", trusted_ref=fx["main_sha"], baseline_only=True,
            )
            self.assertEqual(p_default, p_false)
            self.assertNotIn("Baseline-Only Review Mode", p_default)
            self.assertIn("Baseline-Only Review Mode (0 New Candidate PRs)", p_true)
            self.assertIn("verdict: APPROVE", p_true)
            self.assertIn("NEVER output `verdict: REJECT` with `rejected_prs: none` or `[]`", p_true)

            # Standard APPROVE on surviving PR #101
            _git(work, "merge", "--no-ff", "-m", "merge 101", "pr-101")
            cand_sha = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "--force", "origin", f"{fx['staging_branch']}:refs/heads/{fx['staging_branch']}")
            gh = _FakeGH(fx["bare"])
            seen_prompts: List[str] = []
            sids = iter(["11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"])

            def fake_dispatch(_argv: Any, prompt: str, **_kw: Any) -> Tuple[str, str]:
                seen_prompts.append(prompt)
                owner = "A" if "FINAL CHIEF RELEASE OWNER" in prompt else "B"
                sid = next(sids)
                return _approval_text(owner, cand_sha, sid, "APPROVE", "none"), sid

            with mock.patch.object(gate.ra, "dispatch_chatgpt_owner_eval_with_session", side_effect=fake_dispatch):
                last_sha, accepted, decision, diags, owners, chief = gate.run_owner_approval_gate(
                    gh, "oahcom/test", str(work), fx["main_sha"], fx["integration_base_sha"], cand_sha,
                    fx["today_branch"], fx["staging_branch"], [fx["pr100"]], [fx["pr101"]], ("ci",),
                    timeout_per_pr=60, chatgpt_eval_cmd="echo ok", approval_issue=None,
                    session_db=fx["session_db"],
                    push_staging_fn=lambda: gate.push_staging_with_lease(gh, str(work), fx["staging_branch"], None),
                    wait_for_checks_fn=lambda *a, **k: (True, []),
                    ejected=[], verify_owner_session_fn=lambda *a, **k: (True, "OK"),
                )
            self.assertTrue(decision is not None and decision.approved)
            self.assertEqual(last_sha, cand_sha)
            self.assertEqual(accepted, [100, 101])
            self.assertEqual(diags, [])
            self.assertEqual((owners, chief), (["B"], "A"))
            self.assertTrue(all("Baseline-Only Review Mode" not in p for p in seen_prompts))

    def test_category2_reject_with_pr_rebuilds_pushes_verifies_and_converges(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _setup_fixture_repo(Path(td))
            work: Path = fx["work"]
            _git(work, "merge", "--no-ff", "-m", "merge 101", "pr-101")
            _git(work, "merge", "--no-ff", "-m", "merge 102", "pr-102")
            r1_sha = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "--force", "origin", f"{fx['staging_branch']}:refs/heads/{fx['staging_branch']}")

            gh = _FakeGH(fx["bare"])
            ejected: List[Dict[str, Any]] = []
            ci_calls: List[str] = []
            round_idx = {"n": 0}
            sids = iter([
                "11111111-1111-4111-8111-111111111101",
                "11111111-1111-4111-8111-111111111102",
                "11111111-1111-4111-8111-111111111103",
            ])

            def fake_dispatch(_argv: Any, prompt: str, **_kw: Any) -> Tuple[str, str]:
                sid = next(sids)
                if round_idx["n"] == 0:
                    round_idx["n"] = 1
                    return _approval_text("B", r1_sha, sid, "REJECT", "102"), sid
                cur_head = _git(work, "rev-parse", "HEAD")
                remote_sha = gate._parse_ls_remote_branch_sha(
                    _git(work, "ls-remote", "origin", f"refs/heads/{fx['staging_branch']}"),
                    fx["staging_branch"],
                )
                self.assertEqual(remote_sha, cur_head)
                self.assertNotEqual(cur_head, r1_sha)
                self.assertNotIn("Baseline-Only Review Mode", prompt)
                owner = "A" if "FINAL CHIEF RELEASE OWNER" in prompt else "B"
                return _approval_text(owner, cur_head, sid, "APPROVE", "none"), sid

            with mock.patch.object(gate.ra, "dispatch_chatgpt_owner_eval_with_session", side_effect=fake_dispatch):
                last_sha, accepted, decision, _diags, _owners, _chief = gate.run_owner_approval_gate(
                    gh, "oahcom/test", str(work), fx["main_sha"], fx["integration_base_sha"], r1_sha,
                    fx["today_branch"], fx["staging_branch"], [fx["pr100"]], [fx["pr101"], fx["pr102"]], ("ci",),
                    timeout_per_pr=60, chatgpt_eval_cmd="echo ok", approval_issue=None,
                    session_db=fx["session_db"],
                    push_staging_fn=lambda: gate.push_staging_with_lease(gh, str(work), fx["staging_branch"], None),
                    wait_for_checks_fn=lambda _fn, sha, **_kw: (ci_calls.append(sha) or True, []),
                    ejected=ejected, verify_owner_session_fn=lambda *a, **k: (True, "OK"),
                )
            self.assertTrue(decision is not None and decision.approved)
            self.assertEqual(accepted, [100, 101])
            self.assertEqual([e["number"] for e in ejected], [102])
            self.assertEqual(ci_calls, [last_sha])
            self.assertEqual(
                gate._parse_ls_remote_branch_sha(
                    _git(work, "ls-remote", "origin", f"refs/heads/{fx['staging_branch']}"),
                    fx["staging_branch"],
                ),
                last_sha,
            )

    def test_category3_reject_with_none_or_empty_list_remains_fail_closed(self) -> None:
        sha = "a" * 40
        sid = "33333333-3333-4333-8333-333333333333"
        for bad_rej in ("none", "[]"):
            parsed, reason = ra.parse_owner_approval(
                _approval_text("B", sha, sid, "REJECT", bad_rej),
                expected_owner="B", expected_sha=sha, expected_session_id=sid, require_expected_session_id=True,
            )
            self.assertIsNone(parsed)
            self.assertIn("REJECT verdict requires a non-empty list of positive PR numbers", reason)
            self.assertIn("baseline-only review", reason)
            self.assertIn("Fail-Closed", reason)

        with tempfile.TemporaryDirectory() as td:
            fx = _setup_fixture_repo(Path(td))
            work: Path = fx["work"]
            gh = _FakeGH(fx["bare"])
            ejected: List[Dict[str, Any]] = []
            with mock.patch.object(
                gate.ra, "dispatch_chatgpt_owner_eval_with_session",
                return_value=(_approval_text("B", fx["integration_base_sha"], sid, "REJECT", "none"), sid),
            ):
                _last_sha, _acc, decision, diags, _owners, _chief = gate.run_owner_approval_gate(
                    gh, "oahcom/test", str(work), fx["main_sha"], fx["integration_base_sha"], fx["integration_base_sha"],
                    fx["today_branch"], fx["staging_branch"], [fx["pr100"]], [], ("ci",),
                    timeout_per_pr=60, chatgpt_eval_cmd="echo ok", approval_issue=None,
                    session_db=fx["session_db"],
                    push_staging_fn=lambda: None,
                    wait_for_checks_fn=lambda *a, **k: (True, []),
                    ejected=ejected, verify_owner_session_fn=lambda *a, **k: (True, "OK"),
                )
            self.assertIsNotNone(decision)
            assert decision is not None
            self.assertFalse(decision.approved)
            self.assertEqual(ejected, [])
            self.assertEqual(len(diags), 1)
            self.assertEqual(diags[0]["phase"], "parse")
            self.assertIn("Fail-Closed", diags[0]["reason"])

    def test_category4_rejected_integrated_pr_hard_stops_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _setup_fixture_repo(Path(td))
            work: Path = fx["work"]
            gh = _FakeGH(fx["bare"])
            sid = "44444444-4444-4444-8444-444444444444"
            with mock.patch.object(
                gate.ra, "dispatch_chatgpt_owner_eval_with_session",
                return_value=(_approval_text("B", fx["integration_base_sha"], sid, "REJECT", "100"), sid),
            ):
                with self.assertRaisesRegex(RuntimeError, r"already-integrated PR\(s\) #100"):
                    gate.run_owner_approval_gate(
                        gh, "oahcom/test", str(work), fx["main_sha"], fx["integration_base_sha"], fx["integration_base_sha"],
                        fx["today_branch"], fx["staging_branch"], [fx["pr100"]], [], ("ci",),
                        timeout_per_pr=60, chatgpt_eval_cmd="echo ok", approval_issue=None,
                        session_db=fx["session_db"],
                        push_staging_fn=lambda: None,
                        wait_for_checks_fn=lambda *a, **k: (True, []),
                        ejected=[], verify_owner_session_fn=lambda *a, **k: (True, "OK"),
                    )

    def test_category5_round1_empties_surviving_prs_resets_remote_staging_before_round2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _setup_fixture_repo(Path(td))
            work: Path = fx["work"]
            _git(work, "merge", "--no-ff", "-m", "merge 101", "pr-101")
            r1_sha = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "--force", "origin", f"{fx['staging_branch']}:refs/heads/{fx['staging_branch']}")
            self.assertNotEqual(r1_sha, fx["integration_base_sha"])

            gh = _FakeGH(fx["bare"])
            push_count = {"n": 0}
            ci_calls: List[str] = []
            ejected: List[Dict[str, Any]] = []
            round2_prompts: List[str] = []
            verified_prompt_hashes: Dict[Tuple[str, str], str] = {}

            def push_staging() -> None:
                push_count["n"] += 1
                gh._git_remote(["push", "--force", "origin", f"{fx['staging_branch']}:refs/heads/{fx['staging_branch']}"], cwd=str(work))

            sids = iter([
                "55555555-5555-4555-8555-555555555501",
                "55555555-5555-4555-8555-555555555502",
                "55555555-5555-4555-8555-555555555503",
            ])
            call_n = {"i": 0}

            def fake_dispatch(_argv: Any, prompt: str, **_kw: Any) -> Tuple[str, str]:
                sid = next(sids)
                call_n["i"] += 1
                if call_n["i"] == 1:
                    self.assertNotIn("Baseline-Only Review Mode", prompt)
                    return _approval_text("B", r1_sha, sid, "REJECT", "101"), sid
                # Round 2: remote staging and local HEAD MUST already be reset to integration_base_sha
                self.assertEqual(_git(work, "rev-parse", "HEAD"), fx["integration_base_sha"])
                remote_sha = gate._parse_ls_remote_branch_sha(
                    _git(work, "ls-remote", "origin", f"refs/heads/{fx['staging_branch']}"),
                    fx["staging_branch"],
                )
                self.assertEqual(remote_sha, fx["integration_base_sha"])
                self.assertIn("Baseline-Only Review Mode (0 New Candidate PRs)", prompt)
                round2_prompts.append(prompt)
                owner = "A" if "FINAL CHIEF RELEASE OWNER" in prompt else "B"
                verified_prompt_hashes[(owner, sid)] = hashlib.sha256(prompt.encode("utf-8")).hexdigest()
                return _approval_text(owner, fx["integration_base_sha"], sid, "APPROVE", "none"), sid

            def verify_sqlite(_db: Path, sid: str, sha: str, *, expected_owner: str, expected_prompt_sha256: str, **_kw: Any) -> Tuple[bool, str]:
                if sha == fx["integration_base_sha"]:
                    self.assertEqual(expected_prompt_sha256, verified_prompt_hashes[(expected_owner, sid)])
                return True, "OK"

            with mock.patch.object(gate.ra, "dispatch_chatgpt_owner_eval_with_session", side_effect=fake_dispatch):
                last_sha, accepted, decision, diags, _owners, _chief = gate.run_owner_approval_gate(
                    gh, "oahcom/test", str(work), fx["main_sha"], fx["integration_base_sha"], r1_sha,
                    fx["today_branch"], fx["staging_branch"], [fx["pr100"]], [fx["pr101"]], ("ci",),
                    timeout_per_pr=60, chatgpt_eval_cmd="echo ok", approval_issue=None,
                    session_db=fx["session_db"], push_staging_fn=push_staging,
                    wait_for_checks_fn=lambda _fn, sha, **_kw: (ci_calls.append(sha) or True, []),
                    ejected=ejected, verify_owner_session_fn=verify_sqlite,
                )

            self.assertTrue(decision is not None and decision.approved)
            self.assertEqual(last_sha, fx["integration_base_sha"])
            self.assertEqual(accepted, [100])
            self.assertEqual([e["number"] for e in ejected], [101])
            self.assertEqual(push_count["n"], 1)
            self.assertEqual(ci_calls, [])
            self.assertEqual(len(round2_prompts), 2)
            self.assertEqual(diags, [])

            # Also verify approval_issue path uses identical baseline_only=True prompt hashes for module + chief
            sid_b = "55555555-5555-4555-8555-555555555512"
            sid_a = "55555555-5555-4555-8555-555555555513"
            comments = [
                {"body": _approval_text("B", fx["integration_base_sha"], sid_b, "APPROVE", "none")},
                {"body": _approval_text("A", fx["integration_base_sha"], sid_a, "APPROVE", "none")},
            ]
            gh_issue = _FakeGH(fx["bare"], issue_comments_fn=lambda: comments)
            seen_issue_hashes: Dict[str, str] = {}

            def verify_issue_sqlite(_db: Path, _sid: str, _sha: str, *, expected_owner: str, expected_prompt_sha256: str, **_kw: Any) -> Tuple[bool, str]:
                seen_issue_hashes[expected_owner] = expected_prompt_sha256
                return True, "OK"

            _sha2, _acc2, dec2, diags2, _o2, _c2 = gate.run_owner_approval_gate(
                gh_issue, "oahcom/test", str(work), fx["main_sha"], fx["integration_base_sha"], fx["integration_base_sha"],
                fx["today_branch"], fx["staging_branch"], [fx["pr100"]], [], ("ci",),
                timeout_per_pr=60, chatgpt_eval_cmd=None, approval_issue=99,
                session_db=fx["session_db"], push_staging_fn=lambda: None,
                wait_for_checks_fn=lambda *a, **k: (True, []),
                ejected=[], verify_owner_session_fn=verify_issue_sqlite,
            )
            self.assertTrue(dec2 is not None and dec2.approved)
            self.assertEqual(diags2, [])
            self.assertEqual(seen_issue_hashes["B"], verified_prompt_hashes[("B", "55555555-5555-4555-8555-555555555502")])

    def test_category6_fail_closed_on_reset_push_sha_mismatch_and_rebuild_or_ci_failure(self) -> None:
        # 6a. Strict ls-remote parser edge cases
        valid_sha = "a" * 40
        self.assertEqual(
            gate._parse_ls_remote_branch_sha(f"{valid_sha}\trefs/heads/release-staging/2026-12-09\n", "release-staging/2026-12-09"),
            valid_sha,
        )
        for bad_out in (
            "",
            f"{valid_sha}\trefs/heads/other-branch\n",
            "not-a-sha\trefs/heads/release-staging/2026-12-09\n",
            "only-one-column\n",
            f"{valid_sha}\trefs/heads/release-staging/2026-12-09\n{valid_sha}\trefs/heads/release-staging/2026-12-09\n",
        ):
            with self.assertRaises(RuntimeError):
                gate._parse_ls_remote_branch_sha(bad_out, "release-staging/2026-12-09")

        with tempfile.TemporaryDirectory() as td:
            fx = _setup_fixture_repo(Path(td))
            work: Path = fx["work"]
            gh = _FakeGH(fx["bare"])
            _git(work, "merge", "--no-ff", "-m", "merge 101", "pr-101")
            r1_sha = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "--force", "origin", f"{fx['staging_branch']}:refs/heads/{fx['staging_branch']}")

            # 6b. reset failure -> Fail-Closed without pushing
            push_called = {"n": 0}
            with mock.patch.object(gh, "_run", side_effect=subprocess.CalledProcessError(1, ["git", "reset"])):
                with self.assertRaises(subprocess.CalledProcessError):
                    gate._sync_staging_branch(
                        gh, str(work), fx["integration_base_sha"], fx["today_branch"], fx["staging_branch"], [],
                        lambda: push_called.__setitem__("n", push_called["n"] + 1),
                    )
            self.assertEqual(push_called["n"], 0)

            # 6c. push failure -> Fail-Closed
            with self.assertRaisesRegex(RuntimeError, "push boom"):
                gate._sync_staging_branch(
                    gh, str(work), fx["integration_base_sha"], fx["today_branch"], fx["staging_branch"], [],
                    lambda: (_ for _ in ()).throw(RuntimeError("push boom")),
                )

            # 6d. remote SHA mismatch (push was a no-op so remote stays on stale r1_sha) -> Fail-Closed
            with self.assertRaisesRegex(RuntimeError, "Remote staging SHA mismatch"):
                gate._sync_staging_branch(
                    gh, str(work), fx["integration_base_sha"], fx["today_branch"], fx["staging_branch"], [],
                    lambda: None,
                )

            # 6e. merge conflict during rebuild -> abort, reset, push+verify integration_base_sha, return rebuild_ok=False
            rebuilt_sha, rebuild_ok = gate._sync_staging_branch(
                gh, str(work), fx["integration_base_sha"], fx["today_branch"], fx["staging_branch"], [fx["pr103"]],
                lambda: gh._git_remote(["push", "--force", "origin", f"{fx['staging_branch']}:refs/heads/{fx['staging_branch']}"], cwd=str(work)),
            )
            self.assertFalse(rebuild_ok)
            self.assertEqual(rebuilt_sha, fx["integration_base_sha"])
            self.assertEqual(
                gate._parse_ls_remote_branch_sha(
                    _git(work, "ls-remote", "origin", f"refs/heads/{fx['staging_branch']}"),
                    fx["staging_branch"],
                ),
                fx["integration_base_sha"],
            )

            # 6f. ci_ok=False after rebuild -> restores local + remote staging to integration_base_sha and breaks (no Round 2)
            _git(work, "reset", "--hard", fx["integration_base_sha"])
            _git(work, "merge", "--no-ff", "-m", "merge 101", "pr-101")
            _git(work, "merge", "--no-ff", "-m", "merge 102", "pr-102")
            r1_two = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "--force", "origin", f"{fx['staging_branch']}:refs/heads/{fx['staging_branch']}")
            dispatch_calls = {"n": 0}
            sid = "66666666-6666-4666-8666-666666666666"

            def fake_dispatch_ci_fail(_argv: Any, _prompt: str, **_kw: Any) -> Tuple[str, str]:
                dispatch_calls["n"] += 1
                return _approval_text("B", r1_two, sid, "REJECT", "102"), sid

            with mock.patch.object(gate.ra, "dispatch_chatgpt_owner_eval_with_session", side_effect=fake_dispatch_ci_fail):
                last_sha, accepted, decision, _diags, _owners, _chief = gate.run_owner_approval_gate(
                    gh, "oahcom/test", str(work), fx["main_sha"], fx["integration_base_sha"], r1_two,
                    fx["today_branch"], fx["staging_branch"], [fx["pr100"]], [fx["pr101"], fx["pr102"]], ("ci",),
                    timeout_per_pr=60, chatgpt_eval_cmd="echo ok", approval_issue=None,
                    session_db=fx["session_db"],
                    push_staging_fn=lambda: gate.push_staging_with_lease(gh, str(work), fx["staging_branch"], None),
                    wait_for_checks_fn=lambda *a, **k: (False, ["ci failed"]),
                    ejected=[], verify_owner_session_fn=lambda *a, **k: (True, "OK"),
                )
            self.assertEqual(dispatch_calls["n"], 1)
            self.assertFalse(decision is not None and decision.approved)
            self.assertEqual(last_sha, fx["integration_base_sha"])
            self.assertEqual(accepted, [100])
            self.assertEqual(_git(work, "rev-parse", "HEAD"), fx["integration_base_sha"])
            self.assertEqual(
                gate._parse_ls_remote_branch_sha(
                    _git(work, "ls-remote", "origin", f"refs/heads/{fx['staging_branch']}"),
                    fx["staging_branch"],
                ),
                fx["integration_base_sha"],
            )

    def test_category6g_concurrent_remote_update_rejected_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _setup_fixture_repo(Path(td))
            work: Path = fx["work"]
            _git(work, "merge", "--no-ff", "-m", "merge 101", "pr-101")
            r1_sha = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "--force", "origin", f"{fx['staging_branch']}:refs/heads/{fx['staging_branch']}")

            # Concurrent writer updates remote staging branch from a separate clone
            other = Path(td) / "other"
            _git(Path(td), "clone", str(fx["bare"]), str(other))
            _git(other, "config", "user.name", "concurrent-writer")
            _git(other, "config", "user.email", "other@aimba.local")
            _git(other, "checkout", "-b", fx["staging_branch"], f"origin/{fx['staging_branch']}")
            (other / "concurrent.txt").write_text("concurrent update\n", encoding="utf-8")
            _git(other, "add", "concurrent.txt")
            _git(other, "commit", "-m", "concurrent staging write")
            concurrent_sha = _git(other, "rev-parse", "HEAD")
            _git(other, "push", "origin", f"{fx['staging_branch']}:refs/heads/{fx['staging_branch']}")

            gh = _FakeGH(fx["bare"])
            sid = "77777777-7777-4777-8777-777777777777"

            def fake_dispatch(_argv: Any, _prompt: str, **_kw: Any) -> Tuple[str, str]:
                return _approval_text("B", r1_sha, sid, "REJECT", "101"), sid

            lease = {"sha": r1_sha}

            def leased_push() -> None:
                lease["sha"] = gate.push_staging_with_lease(gh, str(work), fx["staging_branch"], lease["sha"])

            with mock.patch.object(gate.ra, "dispatch_chatgpt_owner_eval_with_session", side_effect=fake_dispatch):
                with self.assertRaises(RuntimeError) as ctx:
                    gate.run_owner_approval_gate(
                        gh, "oahcom/test", str(work), fx["main_sha"], fx["integration_base_sha"], r1_sha,
                        fx["today_branch"], fx["staging_branch"], [fx["pr100"]], [fx["pr101"]], ("ci",),
                        timeout_per_pr=60, chatgpt_eval_cmd="echo ok", approval_issue=None,
                        session_db=fx["session_db"],
                        push_staging_fn=leased_push,
                        wait_for_checks_fn=lambda *a, **k: (True, []),
                        ejected=[], verify_owner_session_fn=lambda *a, **k: (True, "OK"),
                    )
            self.assertIn("failed", str(ctx.exception).lower())
            # Concurrent writer's commit MUST survive untouched on origin
            remote_after = gate._parse_ls_remote_branch_sha(
                _git(work, "ls-remote", "origin", f"refs/heads/{fx['staging_branch']}"),
                fx["staging_branch"],
            )
            self.assertEqual(remote_after, concurrent_sha)

            # Invalid lease SHA also fails closed
            with self.assertRaises(RuntimeError):
                gate.push_staging_with_lease(gh, str(work), fx["staging_branch"], "not-a-sha")

    def test_category6h_cleanup_preserves_concurrent_remote_update_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _setup_fixture_repo(Path(td))
            work: Path = fx["work"]
            gh = _FakeGH(fx["bare"])
            _git(work, "merge", "--no-ff", "-m", "merge 101", "pr-101")
            synced_sha = gate.push_staging_with_lease(gh, str(work), fx["staging_branch"], None)

            # Concurrent writer updates remote staging after sync but before cleanup
            other = Path(td) / "other"
            _git(Path(td), "clone", str(fx["bare"]), str(other))
            _git(other, "config", "user.name", "concurrent-writer")
            _git(other, "config", "user.email", "other@aimba.local")
            _git(other, "checkout", "-b", fx["staging_branch"], f"origin/{fx['staging_branch']}")
            (other / "concurrent_cleanup.txt").write_text("do not delete\n", encoding="utf-8")
            _git(other, "add", "concurrent_cleanup.txt")
            _git(other, "commit", "-m", "concurrent staging write before cleanup")
            concurrent_sha = _git(other, "rev-parse", "HEAD")
            _git(other, "push", "origin", f"{fx['staging_branch']}:refs/heads/{fx['staging_branch']}")

            with self.assertRaises(RuntimeError) as ctx:
                gate.delete_staging_with_lease(gh, str(work), fx["staging_branch"], synced_sha)
            self.assertIn(synced_sha, str(ctx.exception))
            remote_after = gate._parse_ls_remote_branch_sha(
                _git(work, "ls-remote", "origin", f"refs/heads/{fx['staging_branch']}"),
                fx["staging_branch"],
            )
            self.assertEqual(remote_after, concurrent_sha)

            # Deleting with the actual current lease SHA succeeds cleanly
            gate.delete_staging_with_lease(gh, str(work), fx["staging_branch"], concurrent_sha)
            self.assertEqual(
                _git(work, "ls-remote", "origin", f"refs/heads/{fx['staging_branch']}").strip(),
                "",
            )

    def test_category6i_multibatch_failed_speculation_uses_tracked_lease_for_owner_rebuild(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _setup_fixture_repo(Path(td))
            work: Path = fx["work"]
            for num in (101, 102):
                _git(work, "push", "origin", f"pr-{num}:refs/pull/{num}/head")
                _git(work, "branch", "-D", f"pr-{num}")
            gh = _FakeGH(fx["bare"])
            lease: Dict[str, Optional[str]] = {"sha": None}

            def tracked_push() -> None:
                lease["sha"] = gate.push_staging_with_lease(gh, str(work), fx["staging_branch"], lease["sha"])

            # Phase 1B: batch 1 (pr-101) passes; batch 2 (pr-102) speculatively pushes then fails CI completely
            def fake_wait(_fn: Any, sha: str, **_kw: Any) -> Tuple[bool, List[str]]:
                # First batch (pr-101 only) passes; any commit containing f102.txt fails CI
                files = _git(work, "ls-tree", "-r", "--name-only", sha).splitlines()
                has_102 = "crates/memory-domain/cand102.rs" in files
                return (not has_102), (["ci failed"] if has_102 else [])

            ejected: List[Dict[str, Any]] = []
            last_good_sha, surviving = gate.run_staging_integration_batches(
                gh, str(work), [fx["pr101"], fx["pr102"]], fx["today_branch"], fx["integration_base_sha"], ("ci",),
                batch_size=1, timeout_per_pr=60, push_staging_fn=tracked_push,
                wait_for_checks_fn=fake_wait, ejected=ejected,
            )
            self.assertEqual([p.number for p in surviving], [101])
            self.assertNotEqual(lease["sha"], last_good_sha)
            self.assertEqual(
                gate._parse_ls_remote_branch_sha(
                    _git(work, "ls-remote", "origin", f"refs/heads/{fx['staging_branch']}"),
                    fx["staging_branch"],
                ),
                lease["sha"],
            )

            # Phase 1C: Owner rejects pr-101 -> _sync_staging_branch rebuilds to integration_base_sha using tracked lease
            sids = iter(["88888888-8888-4888-8888-888888888801", "88888888-8888-4888-8888-888888888802", "88888888-8888-4888-8888-888888888803"])
            round_idx = {"n": 0}

            def fake_dispatch(_argv: Any, prompt: str, **_kw: Any) -> Tuple[str, str]:
                sid = next(sids)
                if round_idx["n"] == 0:
                    round_idx["n"] = 1
                    return _approval_text("B", last_good_sha, sid, "REJECT", "101"), sid
                owner = "A" if "FINAL CHIEF RELEASE OWNER" in prompt else "B"
                return _approval_text(owner, fx["integration_base_sha"], sid, "APPROVE", "none"), sid

            with mock.patch.object(gate.ra, "dispatch_chatgpt_owner_eval_with_session", side_effect=fake_dispatch):
                final_sha, accepted, decision, _diags, _owners, _chief = gate.run_owner_approval_gate(
                    gh, "oahcom/test", str(work), fx["main_sha"], fx["integration_base_sha"], last_good_sha,
                    fx["today_branch"], fx["staging_branch"], [fx["pr100"]], surviving, ("ci",),
                    timeout_per_pr=60, chatgpt_eval_cmd="echo ok", approval_issue=None,
                    session_db=fx["session_db"], push_staging_fn=tracked_push,
                    wait_for_checks_fn=lambda *a, **k: (True, []),
                    ejected=ejected, verify_owner_session_fn=lambda *a, **k: (True, "OK"),
                )
            self.assertTrue(decision is not None and decision.approved)
            self.assertEqual(final_sha, fx["integration_base_sha"])
            self.assertEqual(accepted, [100])
            self.assertEqual(lease["sha"], fx["integration_base_sha"])
            self.assertEqual(
                gate._parse_ls_remote_branch_sha(
                    _git(work, "ls-remote", "origin", f"refs/heads/{fx['staging_branch']}"),
                    fx["staging_branch"],
                ),
                fx["integration_base_sha"],
            )

    def test_partial_batch_prompt_semantics_and_fail_closed_validation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _setup_fixture_repo(Path(td))
            work: Path = fx["work"]
            sha = fx["integration_base_sha"]
            common = dict(
                release_branch=fx["staging_branch"],
                release_sha=sha,
                pr_numbers=[100],
                changed_files=["crates/memory-domain/integrated.rs"],
                diff_summary="1 file changed",
                trusted_ref=fx["main_sha"],
            )
            # Default and explicit partial_batch=False stay byte-for-byte identical
            p_default = ra.build_owner_review_prompt(work, "A", OWNERS_CFG_MINIMAL, **common)
            p_false = ra.build_owner_review_prompt(
                work, "A", OWNERS_CFG_MINIMAL, partial_batch=False, **common
            )
            self.assertEqual(p_default, p_false)
            self.assertNotIn("Prefix Small-Batch Incremental Promotion Mode", p_default)

            # Fail-Closed: partial_batch=True without source_release_branch raises ValueError
            with self.assertRaises(ValueError):
                ra.build_owner_review_prompt(work, "A", OWNERS_CFG_MINIMAL, partial_batch=True, **common)
            with self.assertRaises(ValueError):
                ra.build_owner_review_prompt(
                    work, "A", OWNERS_CFG_MINIMAL, partial_batch=True, source_release_branch="   ", **common
                )

            # partial_batch=True + baseline_only=True for Stage 1 (B) and Stage 2 (A)
            for oid in ("B", "A"):
                p_partial = ra.build_owner_review_prompt(
                    work, oid, OWNERS_CFG_MINIMAL,
                    baseline_only=True, partial_batch=True,
                    source_release_branch=fx["today_branch"], **common,
                )
                self.assertIn("## Prefix Small-Batch Incremental Promotion Mode", p_partial)
                self.assertIn(f"main..{sha}", p_partial)
                self.assertIn(fx["staging_branch"], p_partial)
                self.assertIn(fx["today_branch"], p_partial)
                self.assertIn("Do NOT `REJECT` solely because", p_partial)
                self.assertIn("NEVER output `verdict: REJECT` with `rejected_prs: none` or `[]`", p_partial)
                self.assertNotIn("Baseline-Only Review Mode", p_partial)
                self.assertNotIn("All newly queued candidate PRs have been ejected", p_partial)

    def test_partial_batch_owner_gate_dual_path_prompt_hash_and_hard_stop(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _setup_fixture_repo(Path(td))
            work: Path = fx["work"]
            sha = fx["integration_base_sha"]
            _git(work, "push", "--force", "origin", f"{fx['staging_branch']}:refs/heads/{fx['staging_branch']}")
            gh = _FakeGH(fx["bare"])
            dispatched_prompts: Dict[str, str] = {}
            verified_hashes_live: Dict[str, str] = {}
            sid_b = "99999999-1111-4111-8111-111111111111"
            sid_a = "99999999-2222-4222-8222-222222222222"

            def fake_dispatch(_argv: Any, prompt: str, **_kw: Any) -> Tuple[str, str]:
                owner = "A" if "FINAL CHIEF RELEASE OWNER" in prompt else "B"
                dispatched_prompts[owner] = prompt
                sid = sid_a if owner == "A" else sid_b
                return _approval_text(owner, sha, sid, "APPROVE", "none"), sid

            def fake_verify_live(_db: Any, _sid: str, _sha: str, **kw: Any) -> Tuple[bool, str]:
                verified_hashes_live[kw["expected_owner"]] = kw["expected_prompt_sha256"]
                return True, "OK"

            with mock.patch.object(gate.ra, "dispatch_chatgpt_owner_eval_with_session", side_effect=fake_dispatch):
                final_sha, accepted, decision, _diags, _owners, _chief = gate.run_owner_approval_gate(
                    gh, "oahcom/test", str(work), fx["main_sha"], sha, sha,
                    fx["today_branch"], fx["staging_branch"], [fx["pr100"]], [], ("ci",),
                    timeout_per_pr=60, chatgpt_eval_cmd="echo ok", approval_issue=None,
                    session_db=fx["session_db"], push_staging_fn=lambda: None,
                    wait_for_checks_fn=lambda *a, **k: (True, []),
                    ejected=[], verify_owner_session_fn=fake_verify_live, partial_batch=True,
                )
            self.assertTrue(decision is not None and decision.approved)
            self.assertEqual(final_sha, sha)
            self.assertEqual(accepted, [100])
            for owner in ("B", "A"):
                self.assertIn("## Prefix Small-Batch Incremental Promotion Mode", dispatched_prompts[owner])
                self.assertIn(fx["today_branch"], dispatched_prompts[owner])
                self.assertNotIn("All newly queued candidate PRs have been ejected", dispatched_prompts[owner])
                expected_h = hashlib.sha256(dispatched_prompts[owner].encode("utf-8")).hexdigest()
                self.assertEqual(verified_hashes_live[owner], expected_h)

            # approval_issue path reconstructs the exact same Stage 1 & Stage 2 prompt hashes
            comments = [
                {"body": _approval_text("B", sha, sid_b, "APPROVE", "none")},
                {"body": _approval_text("A", sha, sid_a, "APPROVE", "none")},
            ]
            gh_issue = _FakeGH(fx["bare"], issue_comments_fn=lambda: comments)
            verified_hashes_issue: Dict[str, str] = {}

            def fake_verify_issue(_db: Any, _sid: str, _sha: str, **kw: Any) -> Tuple[bool, str]:
                verified_hashes_issue[kw["expected_owner"]] = kw["expected_prompt_sha256"]
                return True, "OK"

            _sha2, _acc2, dec2, _d2, _o2, _c2 = gate.run_owner_approval_gate(
                gh_issue, "oahcom/test", str(work), fx["main_sha"], sha, sha,
                fx["today_branch"], fx["staging_branch"], [fx["pr100"]], [], ("ci",),
                timeout_per_pr=60, chatgpt_eval_cmd=None, approval_issue=77,
                session_db=fx["session_db"], push_staging_fn=lambda: None,
                wait_for_checks_fn=lambda *a, **k: (True, []),
                ejected=[], verify_owner_session_fn=fake_verify_issue, partial_batch=True,
            )
            self.assertTrue(dec2 is not None and dec2.approved)
            self.assertEqual(verified_hashes_issue, verified_hashes_live)

            # Fail-Closed: rejecting an integrated PR in partial_batch=True still hard-stops
            def fake_reject_dispatch(_argv: Any, _prompt: str, **_kw: Any) -> Tuple[str, str]:
                return _approval_text("B", sha, sid_b, "REJECT", "100"), sid_b

            with mock.patch.object(gate.ra, "dispatch_chatgpt_owner_eval_with_session", side_effect=fake_reject_dispatch):
                with self.assertRaisesRegex(RuntimeError, "rejected already-integrated PR"):
                    gate.run_owner_approval_gate(
                        gh, "oahcom/test", str(work), fx["main_sha"], sha, sha,
                        fx["today_branch"], fx["staging_branch"], [fx["pr100"]], [], ("ci",),
                        timeout_per_pr=60, chatgpt_eval_cmd="echo ok", approval_issue=None,
                        session_db=fx["session_db"], push_staging_fn=lambda: None,
                        wait_for_checks_fn=lambda *a, **k: (True, []),
                        ejected=[], verify_owner_session_fn=lambda *a, **k: (True, "OK"),
                        partial_batch=True,
                    )


if __name__ == "__main__":
    unittest.main()

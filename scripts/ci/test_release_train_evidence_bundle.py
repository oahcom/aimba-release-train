#!/usr/bin/env python3
"""Unit & negative PoC tests for deterministic inline Owner Gate evidence bundles."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from unittest import mock

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import release_approval as ra
import release_train_eleven_questions as eq
import release_train_evidence_bundle as eb
import release_train_owner_dispatch as od
import release_train_owner_gate as gate
import release_train_owner_gate_collectors as ogc
import release_train_prompt_budget as rpb
from release_train_github import GitHubCLI
from release_train_selection import CandidatePR

OWNER_A_SID = "aaaaaaaa-1111-4111-8111-111111111111"
OWNER_B_SID = "bbbbbbbb-2222-4222-8222-222222222222"

OWNERS_CFG: Dict[str, Any] = {
    "chief_owner": "A",
    "owners": {
        "A": {
            "role": "Chief Release Owner",
            "is_chief_owner": True,
            "prompt_path": "prompts/owner-a.md",
            "path_prefixes": [],
        },
        "B": {
            "role": "Domain Model Owner",
            "is_chief_owner": False,
            "prompt_path": "prompts/owner-b.md",
            "path_prefixes": ["crates/memory-domain/"],
        },
    },
}


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_repo(root: Path, *, change_path: str = "scripts/ci/test_work_item_uniqueness.py", change_body: str = "assert True\n") -> Dict[str, Any]:
    work = root / "repo"
    work.mkdir(parents=True, exist_ok=True)
    _git(work, "init")
    _git(work, "config", "user.email", "ci@example.com")
    _git(work, "config", "user.name", "CI Test")
    (work / "prompts").mkdir(parents=True, exist_ok=True)
    (work / "scripts/ci/config").mkdir(parents=True, exist_ok=True)
    (work / "prompts/owner-a.md").write_text("# Owner A Baseline\n", encoding="utf-8")
    (work / "prompts/owner-b.md").write_text("# Owner B Baseline\n", encoding="utf-8")
    (work / "scripts/ci/config/release-owners.json").write_text(
        json.dumps(OWNERS_CFG), encoding="utf-8"
    )
    target = work / change_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("# base version\n", encoding="utf-8")
    _git(work, "add", ".")
    _git(work, "commit", "-m", "init main")
    _git(work, "branch", "-M", "main")
    main_sha = _git(work, "rev-parse", "HEAD")

    _git(work, "checkout", "-b", "release/2026-12-12")
    target.write_text(change_body, encoding="utf-8")
    _git(work, "add", ".")
    _git(work, "commit", "-m", "feat: candidate change (#3928)")
    cand_sha = _git(work, "rev-parse", "HEAD")

    session_db = root / "sessions.db"
    session_db.write_bytes(b"")
    return {
        "work": work,
        "main_sha": main_sha,
        "cand_sha": cand_sha,
        "session_db": str(session_db),
    }


def _make_pr(num: int, sha: str, title: str = "Candidate PR") -> CandidatePR:
    return CandidatePR(
        number=num,
        title=title,
        head_sha=sha,
        created_at="2026-12-12T01:00:00Z",
        is_draft=False,
        labels=[],
        checks={},
        comments=[],
    )


def _q11_approval(owner: str, sha: str, sid: str, summary: str) -> str:
    qs = "\n".join(
        f"- Q{i}: Verified inline unified diff, SHA-256, CI checks, and invariants for {owner} on {sha[:12]}."
        for i in range(1, 12)
    )
    return (
        f"{qs}\n\n"
        "AIMBA_RELEASE_APPROVAL:\n"
        f"owner: {owner}\n"
        f"release_sha: {sha}\n"
        f"session_id: {sid}\n"
        "verdict: APPROVE\n"
        "rejected_prs: none\n"
        f"summary: {summary}\n"
    )


class _StubGH:
    def __init__(
        self,
        *,
        check_runs: Optional[List[Dict[str, Any]]] = None,
        check_runs_error: Optional[Exception] = None,
        issue_comments: Optional[List[Dict[str, Any]]] = None,
    ) -> None:
        self._check_runs = check_runs
        self._check_runs_error = check_runs_error
        self._comments = issue_comments or []
        self.ejected: List[Tuple[int, str]] = []

    def _run(self, cmd: List[str], cwd: Optional[str] = None) -> str:
        proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, check=True)
        return proc.stdout

    def _run_with_transient_retry(self, _cmd: List[str], **_kw: Any) -> str:
        return json.dumps([self._comments])

    def get_check_runs(self, _sha: str) -> List[Dict[str, Any]]:
        if self._check_runs_error is not None:
            raise self._check_runs_error
        return list(self._check_runs or [])

    def eject_pr(self, pr_number: int, reason: str) -> None:
        self.ejected.append((pr_number, reason))


class TestInlineEvidenceBundle(unittest.TestCase):
    def test_chief_owner_a_zero_stage1_owners_receives_complete_inline_bundle_and_hash_parity(self) -> None:
        """Reproduces 10:00 CST (#3928/#3989) scenario: 0 impacted module owners, Chief Owner A only."""
        with tempfile.TemporaryDirectory() as td:
            fx = _init_repo(
                Path(td),
                change_path="scripts/ci/test_work_item_uniqueness.py",
                change_body="def test_unique_claim():\n    assert 'AID-2027-1026' != ''\n",
            )
            sha = fx["cand_sha"]
            prs = [_make_pr(3928, sha, "chore: AID-2027-1015 evidence"), _make_pr(3989, sha, "fix: uniqueness baseline")]
            green_checks = [
                {"id": 10, "name": "rt-gates", "status": "completed", "conclusion": "success", "app": {"id": 15368}},
                {"id": 11, "name": "GOV-DOC-001 structural checks", "status": "completed", "conclusion": "success", "app": {"id": 15368}},
            ]
            gh = _StubGH(check_runs=green_checks)
            dispatched: Dict[str, str] = {}
            live_hashes: Dict[str, str] = {}

            def fake_dispatch(_argv: Any, prompt: str, **_kw: Any) -> Tuple[str, str]:
                dispatched["A"] = prompt
                return _q11_approval("A", sha, OWNER_A_SID, "Verified inline diff and CI checks for #3928/#3989"), OWNER_A_SID

            def fake_verify(_db: Any, _sid: str, _sha: str, **kw: Any) -> Tuple[bool, str]:
                live_hashes[kw["expected_owner"]] = kw["expected_prompt_sha256"]
                return True, "OK"

            with mock.patch.object(gate.ra, "dispatch_chatgpt_owner_eval_with_session", side_effect=fake_dispatch):
                final_sha, accepted, decision, _diags, owners, chief = gate.run_owner_approval_gate(
                    gh,
                    "oahcom/AiMemoryBrainArchitecture",
                    str(fx["work"]),
                    fx["main_sha"],
                    sha,
                    sha,
                    "release/2026-12-12",
                    "release-staging/2026-12-12",
                    prs,
                    [],
                    ("rt-gates", "GOV-DOC-001 structural checks"),
                    timeout_per_pr=60,
                    chatgpt_eval_cmd="echo ok",
                    approval_issue=None,
                    session_db=fx["session_db"],
                    push_staging_fn=lambda: None,
                    wait_for_checks_fn=lambda *a, **k: (True, []),
                    ejected=[],
                    verify_owner_session_fn=fake_verify,
                    require_inline_evidence_bundle=True,
                )

            self.assertEqual(final_sha, sha)
            self.assertEqual(accepted, [3928, 3989])
            self.assertEqual(owners, [])
            self.assertEqual(chief, "A")
            self.assertIsNotNone(decision)
            assert decision is not None
            self.assertTrue(decision.approved, decision.reason)

            prompt_a = dispatched["A"]
            self.assertIn(eb.EVIDENCE_BUNDLE_COMPLETE_MARKER, prompt_a)
            self.assertIn(f"`{fx['main_sha']}..{sha}`", prompt_a)
            self.assertIn("def test_unique_claim():", prompt_a)
            self.assertIn("`rt-gates` [REQUIRED]: `completed` / `success`", prompt_a)
            self.assertIn("Impacted Stage 1 Owners (0): none matched", prompt_a)
            self.assertIn("基于控制面内联证据包直接审计", prompt_a)
            self.assertIn("严禁**仅因当前会话缺少 Rmc 或 GitHub 工具访问而 `REJECT`", prompt_a)
            self.assertNotIn("## 通过 Rmc 直接核查仓库", prompt_a)
            self.assertLess(len(prompt_a.encode("utf-8")), rpb.PROMPT_HARD_BYTE_LIMIT)

            # Verify approval_issue path produces byte-for-byte identical prompt SHA-256
            issue_hashes: Dict[str, str] = {}
            gh_issue = _StubGH(
                check_runs=green_checks,
                issue_comments=[{"body": _q11_approval("A", sha, OWNER_A_SID, "Verified inline diff and CI checks for #3928/#3989")}],
            )

            def fake_verify_issue(_db: Any, _sid: str, _sha: str, **kw: Any) -> Tuple[bool, str]:
                issue_hashes[kw["expected_owner"]] = kw["expected_prompt_sha256"]
                return True, "OK"

            _s2, _a2, dec2, _d2, _o2, _c2 = gate.run_owner_approval_gate(
                gh_issue,
                "oahcom/AiMemoryBrainArchitecture",
                str(fx["work"]),
                fx["main_sha"],
                sha,
                sha,
                "release/2026-12-12",
                "release-staging/2026-12-12",
                prs,
                [],
                ("rt-gates", "GOV-DOC-001 structural checks"),
                timeout_per_pr=60,
                chatgpt_eval_cmd=None,
                approval_issue=77,
                session_db=fx["session_db"],
                push_staging_fn=lambda: None,
                wait_for_checks_fn=lambda *a, **k: (True, []),
                ejected=[],
                verify_owner_session_fn=fake_verify_issue,
                require_inline_evidence_bundle=True,
            )
            self.assertIsNotNone(dec2)
            assert dec2 is not None
            self.assertTrue(dec2.approved, dec2.reason)
            self.assertEqual(issue_hashes, live_hashes)

    def test_stage1_and_stage2_both_receive_inline_bundle_and_stage1_records(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _init_repo(
                Path(td),
                change_path="crates/memory-domain/lib.rs",
                change_body="pub fn version() -> u32 { 42 }\n",
            )
            sha = fx["cand_sha"]
            prs = [_make_pr(4100, sha, "feat(domain): bump version")]
            green_checks = [{"id": 1, "name": "rust-workspace-test", "status": "completed", "conclusion": "success", "app": {"id": 15368}}]
            gh = _StubGH(check_runs=green_checks)
            dispatched: Dict[str, str] = {}

            def fake_dispatch(_argv: Any, prompt: str, **_kw: Any) -> Tuple[str, str]:
                if "FINAL CHIEF RELEASE OWNER" in prompt:
                    dispatched["A"] = prompt
                    return _q11_approval("A", sha, OWNER_A_SID, "Verified inline diff and Stage 1 Owner B approval"), OWNER_A_SID
                dispatched["B"] = prompt
                return _q11_approval("B", sha, OWNER_B_SID, "Verified crates/memory-domain/lib.rs inline diff"), OWNER_B_SID

            with mock.patch.object(gate.ra, "dispatch_chatgpt_owner_eval_with_session", side_effect=fake_dispatch):
                _s, _a, decision, _d, owners, _c = gate.run_owner_approval_gate(
                    gh,
                    "oahcom/AiMemoryBrainArchitecture",
                    str(fx["work"]),
                    fx["main_sha"],
                    sha,
                    sha,
                    "release/2026-12-12",
                    "release-staging/2026-12-12",
                    prs,
                    [],
                    ("rust-workspace-test",),
                    timeout_per_pr=60,
                    chatgpt_eval_cmd="echo ok",
                    approval_issue=None,
                    session_db=fx["session_db"],
                    push_staging_fn=lambda: None,
                    wait_for_checks_fn=lambda *a, **k: (True, []),
                    ejected=[],
                    verify_owner_session_fn=lambda *_a, **_k: (True, "OK"),
                    require_inline_evidence_bundle=True,
                )
            self.assertEqual(owners, ["B"])
            self.assertIsNotNone(decision)
            assert decision is not None
            self.assertTrue(decision.approved, decision.reason)
            self.assertIn(eb.EVIDENCE_BUNDLE_COMPLETE_MARKER, dispatched["B"])
            self.assertIn("pub fn version() -> u32 { 42 }", dispatched["B"])
            self.assertIn(eb.EVIDENCE_BUNDLE_COMPLETE_MARKER, dispatched["A"])
            self.assertIn(f"Owner B: `APPROVE` (session=`{OWNER_B_SID}`, release_sha=`{sha}`)", dispatched["A"])

    def test_negative_poc_patch_exceeds_budget_fails_closed_at_collection_and_dispatch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            big_body = "\n".join(f"line_{i} = 'payload_{i:04d}'" for i in range(80)) + "\n"
            fx = _init_repo(Path(td), change_body=big_body)
            sha = fx["cand_sha"]
            prs = [_make_pr(3928, sha)]
            green_checks = [{"id": 1, "name": "rt-gates", "status": "completed", "conclusion": "success", "app": {"id": 15368}}]

            # Strict default: raises EvidenceBundleError before dispatch
            with self.assertRaises(eb.EvidenceBundleError) as ctx:
                eb.collect_owner_evidence_bundle(
                    tmpdir=fx["work"],
                    repo="oahcom/AiMemoryBrainArchitecture",
                    main_sha=fx["main_sha"],
                    release_sha=sha,
                    changed_files=["scripts/ci/test_work_item_uniqueness.py"],
                    approval_prs=prs,
                    active_required_checks=("rt-gates",),
                    check_runs=green_checks,
                    max_patch_bytes=128,
                    fail_closed_on_incomplete=True,
                )
            self.assertIn("raw_diff_exceeds_budget", str(ctx.exception))

            # Even if rendered with fail_closed_on_incomplete=False, dispatch & issue guards refuse APPROVE
            bundle = eb.collect_owner_evidence_bundle(
                tmpdir=fx["work"],
                repo="oahcom/AiMemoryBrainArchitecture",
                main_sha=fx["main_sha"],
                release_sha=sha,
                changed_files=["scripts/ci/test_work_item_uniqueness.py"],
                approval_prs=prs,
                active_required_checks=("rt-gates",),
                check_runs=green_checks,
                max_patch_bytes=128,
                fail_closed_on_incomplete=False,
            )
            self.assertFalse(bundle.is_complete)
            self.assertTrue(bundle.patch_truncated)
            rendered = eb.render_owner_evidence_bundle(bundle, is_chief=True)
            self.assertIn(eb.EVIDENCE_BUNDLE_INCOMPLETE_MARKER, rendered)
            inc, reason = eb.prompt_has_incomplete_evidence_bundle(rendered)
            self.assertTrue(inc, reason)

            # Dispatch layer must fail closed without invoking eval_argv
            called = False

            class _NeverDispatchRa:
                def dispatch_owner_eval_with_retry(self, *_a: Any, **_k: Any) -> Tuple[str, str]:
                    nonlocal called
                    called = True
                    return _q11_approval("A", sha, OWNER_A_SID, "Should never run"), OWNER_A_SID

            parsed, diag = od.eval_owner_via_cmd(
                eval_argv=["python3", "fake.py"],
                prompt=rendered,
                owner_id="A",
                stage="chief",
                round_num=1,
                last_good_sha=sha,
                session_db=fx["session_db"],
                forbidden_sessions=[],
                verify_owner_session_fn=lambda *_a, **_k: (True, "OK"),
                find_verified_owner_session_fn=lambda *_a, **_k: None,
                ra_mod=_NeverDispatchRa(),
            )
            self.assertIsNone(parsed)
            self.assertFalse(called)
            self.assertIsNotNone(diag)
            assert diag is not None
            self.assertEqual(diag["phase"], "evidence_bundle_guard")

            # approval_issue verification path must also refuse APPROVE
            diags: List[Dict[str, Any]] = []
            verified = ogc.verify_issue_owner_comments(
                [{"body": _q11_approval("A", sha, OWNER_A_SID, "Forged approve on truncated bundle")}],
                owner_id="A",
                stage="chief",
                round_num=1,
                last_good_sha=sha,
                session_db=fx["session_db"],
                expected_prompt_sha=hashlib.sha256(rendered.encode("utf-8")).hexdigest(),
                verify_owner_session_fn=lambda *_a, **_k: (True, "OK"),
                approval_diagnostics=diags,
                ra_mod=ra,
                record_diag_fn=gate._record_approval_diag,
                expected_prompt=rendered,
            )
            self.assertEqual(verified, [])
            self.assertEqual(len(diags), 1)
            self.assertEqual(diags[0]["phase"], "evidence_bundle_guard")

    def test_negative_poc_missing_or_failed_ci_and_git_errors_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _init_repo(Path(td))
            sha = fx["cand_sha"]
            prs = [_make_pr(3928, sha)]

            # Missing CI check runs
            with self.assertRaises(eb.EvidenceBundleError) as ctx1:
                eb.collect_owner_evidence_bundle(
                    tmpdir=fx["work"],
                    repo="oahcom/AiMemoryBrainArchitecture",
                    main_sha=fx["main_sha"],
                    release_sha=sha,
                    changed_files=["scripts/ci/test_work_item_uniqueness.py"],
                    approval_prs=prs,
                    active_required_checks=("rt-gates",),
                    check_runs=None,
                    require_ci_check_runs=True,
                )
            self.assertIn("missing_required_ci_check_runs", str(ctx1.exception))

            # Non-green required CI check
            with self.assertRaises(eb.EvidenceBundleError) as ctx2:
                eb.collect_owner_evidence_bundle(
                    tmpdir=fx["work"],
                    repo="oahcom/AiMemoryBrainArchitecture",
                    main_sha=fx["main_sha"],
                    release_sha=sha,
                    changed_files=["scripts/ci/test_work_item_uniqueness.py"],
                    approval_prs=prs,
                    active_required_checks=("rt-gates",),
                    check_runs=[{"id": 5, "name": "rt-gates", "status": "completed", "conclusion": "failure", "app": {"id": 15368}}],
                )
            self.assertIn("required_ci_not_green", str(ctx2.exception))

            # Empty raw diff for non-empty changed_files
            with self.assertRaises(eb.EvidenceBundleError) as ctx3:
                eb.collect_owner_evidence_bundle(
                    tmpdir=fx["work"],
                    repo="oahcom/AiMemoryBrainArchitecture",
                    main_sha=fx["main_sha"],
                    release_sha=sha,
                    changed_files=["scripts/ci/test_work_item_uniqueness.py"],
                    approval_prs=prs,
                    active_required_checks=(),
                    run_git_fn=lambda _argv: "",
                )
            self.assertIn("empty raw git diff", str(ctx3.exception).lower())

            # Invalid short SHA
            with self.assertRaises(eb.EvidenceBundleError):
                eb.collect_owner_evidence_bundle(
                    tmpdir=fx["work"],
                    repo="oahcom/AiMemoryBrainArchitecture",
                    main_sha=fx["main_sha"][:12],
                    release_sha=sha,
                    changed_files=["scripts/ci/test_work_item_uniqueness.py"],
                    approval_prs=prs,
                )

            # gh.get_check_runs exception in run_owner_approval_gate fails closed
            gh_err = _StubGH(check_runs_error=RuntimeError("GitHub 502"))
            with self.assertRaises(eb.EvidenceBundleError) as ctx4:
                gate.run_owner_approval_gate(
                    gh_err,
                    "oahcom/AiMemoryBrainArchitecture",
                    str(fx["work"]),
                    fx["main_sha"],
                    sha,
                    sha,
                    "release/2026-12-12",
                    "release-staging/2026-12-12",
                    prs,
                    [],
                    ("rt-gates",),
                    timeout_per_pr=60,
                    chatgpt_eval_cmd="echo ok",
                    approval_issue=None,
                    session_db=fx["session_db"],
                    push_staging_fn=lambda: None,
                    wait_for_checks_fn=lambda *a, **k: (True, []),
                    ejected=[],
                    require_inline_evidence_bundle=True,
                )
            self.assertIn("Failed to fetch CI check runs", str(ctx4.exception))

    def test_negative_poc_prompt_budget_truncation_of_evidence_bundle_detected_fail_closed(self) -> None:
        huge_bundle = (
            f"{eb.EVIDENCE_BUNDLE_HEADER}\n"
            f"- Status: `{eb.EVIDENCE_BUNDLE_COMPLETE_MARKER}`\n"
            + ("+diff line payload 0123456789abcdef\n" * 1200)
            + "\n"
        )
        res = rpb.enforce_owner_prompt_byte_budget(
            global_contract="# Contract\n",
            baseline_prompt="# Owner A\n",
            header_block="# FINAL CHIEF RELEASE OWNER SIGN-OFF\n- Candidate HEAD SHA: `" + "a" * 40 + "`\n\n",
            roster_block="",
            prior_block="",
            files_header="## Changed Files\n",
            files_body="- `scripts/ci/a.py`",
            diff_header="## Diff Summary\n",
            diff_body="1 file changed",
            evidence_bundle_block=huge_bundle,
            core_footer_block=eq.build_eleven_questions_prompt_block(
                release_sha="a" * 40, trusted_ref="b" * 40, inline_evidence_provided=True
            )
            + "## Mandatory Output Contract\nAIMBA_RELEASE_APPROVAL:\n",
        )
        self.assertTrue(res.truncated)
        self.assertIn("evidence_bundle", res.truncated_sections)
        self.assertLess(res.final_bytes, rpb.PROMPT_HARD_BYTE_LIMIT)
        inc, reason = eb.prompt_has_incomplete_evidence_bundle(res.prompt_text)
        self.assertTrue(inc, reason)

    def test_github_client_auto_enables_inline_evidence_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _init_repo(Path(td))
            sha = fx["cand_sha"]
            prs = [_make_pr(3928, sha)]
            gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture", dry_run=True)
            dispatched: Dict[str, str] = {}

            def fake_dispatch(_argv: Any, prompt: str, **_kw: Any) -> Tuple[str, str]:
                dispatched["A"] = prompt
                return _q11_approval("A", sha, OWNER_A_SID, "Verified inline diff via auto-enabled GitHubClient"), OWNER_A_SID

            with (
                mock.patch.object(
                    gh,
                    "get_check_runs",
                    return_value=[{"id": 1, "name": "rt-gates", "status": "completed", "conclusion": "success", "app": {"id": 15368}}],
                ),
                mock.patch.object(gate.ra, "dispatch_chatgpt_owner_eval_with_session", side_effect=fake_dispatch),
            ):
                _s, _a, decision, _d, _o, _c = gate.run_owner_approval_gate(
                    gh,
                    "oahcom/AiMemoryBrainArchitecture",
                    str(fx["work"]),
                    fx["main_sha"],
                    sha,
                    sha,
                    "release/2026-12-12",
                    "release-staging/2026-12-12",
                    prs,
                    [],
                    ("rt-gates",),
                    timeout_per_pr=60,
                    chatgpt_eval_cmd="echo ok",
                    approval_issue=None,
                    session_db=fx["session_db"],
                    push_staging_fn=lambda: None,
                    wait_for_checks_fn=lambda *a, **k: (True, []),
                    ejected=[],
                    verify_owner_session_fn=lambda *_a, **_k: (True, "OK"),
                )
            self.assertIsNotNone(decision)
            assert decision is not None
            self.assertTrue(decision.approved, decision.reason)
            self.assertIn(eb.EVIDENCE_BUNDLE_COMPLETE_MARKER, dispatched["A"])

    def test_p1_1_spoofed_app_id_and_missing_app_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _init_repo(Path(td))
            sha = fx["cand_sha"]
            prs = [_make_pr(3928, sha)]
            for bad_checks in (
                [{"id": 99, "name": "rt-gates", "status": "completed", "conclusion": "success", "app": {"id": 99999}}],
                [{"id": 99, "name": "rt-gates", "status": "completed", "conclusion": "success"}],
                [{"id": 99, "name": "rt-gates", "status": "completed", "conclusion": "success", "app": {"id": True}}],
            ):
                with self.assertRaises(eb.EvidenceBundleError) as ctx:
                    eb.collect_owner_evidence_bundle(
                        tmpdir=fx["work"],
                        repo="oahcom/AiMemoryBrainArchitecture",
                        main_sha=fx["main_sha"],
                        release_sha=sha,
                        changed_files=["scripts/ci/test_work_item_uniqueness.py"],
                        approval_prs=prs,
                        active_required_checks=("rt-gates",),
                        check_runs=bad_checks,
                    )
                self.assertIn("required_ci_not_green (rt-gates:missing)", str(ctx.exception))

    def test_p1_1_duplicate_check_runs_newest_first_without_id_and_by_timestamp(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _init_repo(Path(td))
            sha = fx["cand_sha"]
            prs = [_make_pr(3928, sha)]

            # GitHub API returns newest-first; missing id must keep index 0 (in_progress) over index 1 (success)
            with self.assertRaises(eb.EvidenceBundleError) as ctx1:
                eb.collect_owner_evidence_bundle(
                    tmpdir=fx["work"],
                    repo="oahcom/AiMemoryBrainArchitecture",
                    main_sha=fx["main_sha"],
                    release_sha=sha,
                    changed_files=["scripts/ci/test_work_item_uniqueness.py"],
                    approval_prs=prs,
                    active_required_checks=("rt-gates",),
                    check_runs=[
                        {"name": "rt-gates", "status": "in_progress", "conclusion": None, "app": {"id": 15368}},
                        {"name": "rt-gates", "status": "completed", "conclusion": "success", "app": {"id": 15368}},
                    ],
                )
            self.assertIn("required_ci_not_green", str(ctx1.exception))

            # Newer timestamp failure overrides older success regardless of list order
            with self.assertRaises(eb.EvidenceBundleError) as ctx2:
                eb.collect_owner_evidence_bundle(
                    tmpdir=fx["work"],
                    repo="oahcom/AiMemoryBrainArchitecture",
                    main_sha=fx["main_sha"],
                    release_sha=sha,
                    changed_files=["scripts/ci/test_work_item_uniqueness.py"],
                    approval_prs=prs,
                    active_required_checks=("rt-gates",),
                    check_runs=[
                        {
                            "id": 10,
                            "name": "rt-gates",
                            "status": "completed",
                            "conclusion": "success",
                            "created_at": "2026-12-12T01:00:00Z",
                            "app": {"id": 15368},
                        },
                        {
                            "id": 11,
                            "name": "rt-gates",
                            "status": "completed",
                            "conclusion": "failure",
                            "created_at": "2026-12-12T02:00:00Z",
                            "app": {"id": 15368},
                        },
                    ],
                )
            self.assertIn("required_ci_not_green", str(ctx2.exception))

    def test_p1_2_diff_containing_guard_literals_does_not_trigger_self_dos(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            payload = (
                'MARKER_1 = "AIMBA_INLINE_EVIDENCE_BUNDLE: INCOMPLETE"\n'
                'MARKER_2 = "[TRUNCATED: evidence_bundle (10/20 bytes)]"\n'
                'MARKER_3 = "[PROMPT_BUDGET_TRUNCATED: raw_bytes=100 limit_bytes=50 trimmed=evidence_bundle]"\n'
                'FENCE_LINE = "~~~"\n'
            )
            fx = _init_repo(Path(td), change_body=payload)
            sha = fx["cand_sha"]
            prs = [_make_pr(3928, sha)]
            green_checks = [{"id": 1, "name": "rt-gates", "status": "completed", "conclusion": "success", "app": {"id": 15368}}]
            bundle = eb.collect_owner_evidence_bundle(
                tmpdir=fx["work"],
                repo="oahcom/AiMemoryBrainArchitecture",
                main_sha=fx["main_sha"],
                release_sha=sha,
                changed_files=["scripts/ci/test_work_item_uniqueness.py"],
                approval_prs=prs,
                active_required_checks=("rt-gates",),
                check_runs=green_checks,
            )
            rendered = eb.render_owner_evidence_bundle(bundle, is_chief=True)
            self.assertIn(eb.EVIDENCE_BUNDLE_COMPLETE_MARKER, rendered)
            inc, reason = eb.prompt_has_incomplete_evidence_bundle(rendered)
            self.assertFalse(inc, reason)

            # Real outside-fence truncation must still fail closed
            tampered = rendered + "\n[TRUNCATED: evidence_bundle (100/200 bytes)]\n"
            inc2, reason2 = eb.prompt_has_incomplete_evidence_bundle(tampered)
            self.assertTrue(inc2, reason2)

    def test_p1_3_stage1_domain_slicing_handles_embedded_b_slash_c_quoted_and_empty_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _init_repo(Path(td), change_path="other/z.txt", change_body="other change\n")
            work = fx["work"]
            spaced = work / "docs/a b/c.txt"
            spaced.parent.mkdir(parents=True, exist_ok=True)
            spaced.write_text("spaced file content\n", encoding="utf-8")
            unicode_file = work / "docs/说明.txt"
            unicode_file.write_text("unicode file content\n", encoding="utf-8")
            _git(work, "add", ".")
            _git(work, "commit", "-m", "feat: add spaced and unicode paths")
            sha = _git(work, "rev-parse", "HEAD")
            prs = [_make_pr(4200, sha)]
            green_checks = [{"id": 1, "name": "rt-gates", "status": "completed", "conclusion": "success", "app": {"id": 15368}}]
            bundle = eb.collect_owner_evidence_bundle(
                tmpdir=work,
                repo="oahcom/AiMemoryBrainArchitecture",
                main_sha=fx["main_sha"],
                release_sha=sha,
                changed_files=["docs/a b/c.txt", "docs/说明.txt", "other/z.txt"],
                approval_prs=prs,
                active_required_checks=("rt-gates",),
                check_runs=green_checks,
            )

            rendered_spaced = eb.render_owner_evidence_bundle(
                bundle, is_chief=False, scoped_files=["docs/a b/c.txt"]
            )
            self.assertIn(eb.EVIDENCE_BUNDLE_COMPLETE_MARKER, rendered_spaced)
            self.assertIn("spaced file content", rendered_spaced)
            self.assertNotIn("other change", rendered_spaced)

            rendered_unicode = eb.render_owner_evidence_bundle(
                bundle, is_chief=False, scoped_files=["docs/说明.txt"]
            )
            self.assertIn(eb.EVIDENCE_BUNDLE_COMPLETE_MARKER, rendered_unicode)
            self.assertIn("unicode file content", rendered_unicode)
            self.assertNotIn("other change", rendered_unicode)

            # Non-empty scoped_files with empty slice must fail closed
            with self.assertRaises(eb.EvidenceBundleError) as ctx:
                eb.render_owner_evidence_bundle(
                    bundle, is_chief=False, scoped_files=["nonexistent/missing.py"]
                )
            self.assertIn("Domain-scoped unified diff slice is empty", str(ctx.exception))

            rendered_inc = eb.render_owner_evidence_bundle(
                bundle,
                is_chief=False,
                scoped_files=["nonexistent/missing.py"],
                fail_closed_on_empty_scope=False,
            )
            self.assertIn(eb.EVIDENCE_BUNDLE_INCOMPLETE_MARKER, rendered_inc)
            inc, reason = eb.prompt_has_incomplete_evidence_bundle(rendered_inc)
            self.assertTrue(inc, reason)

    def test_p2_1_invalid_max_patch_bytes_raises_evidence_bundle_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _init_repo(Path(td))
            sha = fx["cand_sha"]
            prs = [_make_pr(3928, sha)]
            green_checks = [{"id": 1, "name": "rt-gates", "status": "completed", "conclusion": "success", "app": {"id": 15368}}]
            for bad_val in (True, False, 0, -5, "1024"):
                with self.assertRaises(eb.EvidenceBundleError):
                    eb.collect_owner_evidence_bundle(
                        tmpdir=fx["work"],
                        repo="oahcom/AiMemoryBrainArchitecture",
                        main_sha=fx["main_sha"],
                        release_sha=sha,
                        changed_files=["scripts/ci/test_work_item_uniqueness.py"],
                        approval_prs=prs,
                        active_required_checks=("rt-gates",),
                        check_runs=green_checks,
                        max_patch_bytes=bad_val,  # type: ignore[arg-type]
                    )

    def test_p2_2_optional_non_required_checks_do_not_affect_bundle_sha256_or_render(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _init_repo(Path(td))
            sha = fx["cand_sha"]
            prs = [_make_pr(3928, sha)]
            base_checks = [{"id": 1, "name": "rt-gates", "status": "completed", "conclusion": "success", "app": {"id": 15368}}]
            noisy_checks = [
                *base_checks,
                {"id": 2, "name": "optional-flaky-check", "status": "completed", "conclusion": "failure", "app": {"id": 15368}},
                {"id": 3, "name": "third-party-bot", "status": "in_progress", "conclusion": None, "app": {"id": 99999}},
            ]
            b1 = eb.collect_owner_evidence_bundle(
                tmpdir=fx["work"],
                repo="oahcom/AiMemoryBrainArchitecture",
                main_sha=fx["main_sha"],
                release_sha=sha,
                changed_files=["scripts/ci/test_work_item_uniqueness.py"],
                approval_prs=prs,
                active_required_checks=("rt-gates",),
                check_runs=base_checks,
            )
            b2 = eb.collect_owner_evidence_bundle(
                tmpdir=fx["work"],
                repo="oahcom/AiMemoryBrainArchitecture",
                main_sha=fx["main_sha"],
                release_sha=sha,
                changed_files=["scripts/ci/test_work_item_uniqueness.py"],
                approval_prs=prs,
                active_required_checks=("rt-gates",),
                check_runs=noisy_checks,
            )
            self.assertEqual(b1.bundle_sha256, b2.bundle_sha256)
            self.assertEqual(b1.ci_checks, b2.ci_checks)
            self.assertEqual(
                eb.render_owner_evidence_bundle(b1, is_chief=True),
                eb.render_owner_evidence_bundle(b2, is_chief=True),
            )


if __name__ == "__main__":
    unittest.main()

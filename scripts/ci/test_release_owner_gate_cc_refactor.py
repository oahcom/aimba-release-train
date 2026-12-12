"""Regression tests for run_owner_approval_gate CC decomposition and retry resolver dedup."""
from __future__ import annotations

import ast
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import chatgpt_eval_dispatch as disp
import release_approval as ra
import release_train_common as rtc
import release_train_owner_gate as gate
from release_train_selection import CandidatePR


def _ast_cc(node: ast.AST) -> int:
    complexity = 1
    for child in ast.walk(node):
        if isinstance(
            child,
            (ast.If, ast.While, ast.For, ast.AsyncFor, ast.ExceptHandler, ast.With, ast.AsyncWith, ast.IfExp),
        ):
            complexity += 1
        elif isinstance(child, ast.BoolOp):
            complexity += len(child.values) - 1
        elif isinstance(child, ast.comprehension):
            complexity += 1 + len(child.ifs)
    return complexity


def _make_pr(number: int, *, worker_session: str = "", extra_comments: list[str] | None = None) -> CandidatePR:
    comments = list(extra_comments or [])
    if worker_session:
        payload = json.dumps({"worker_session": worker_session})
        comments.append(f"<!-- AIMBA_REVIEW_EVIDENCE: {payload} -->")
    return CandidatePR(
        number=number,
        title=f"PR #{number}",
        head_sha=f"{number:040x}",
        created_at="2026-12-10T00:00:00Z",
        is_draft=False,
        labels=["ready-for-release"],
        comments=comments,
    )


def _make_approval(
    owner: str,
    sha: str,
    *,
    verdict: str = "APPROVE",
    session_id: str = "11111111-1111-4111-8111-111111111111",
    rejected_prs: list[int] | None = None,
) -> ra.OwnerApproval:
    return ra.OwnerApproval(
        owner=owner,
        verdict=verdict,
        release_sha=sha,
        session_id=session_id,
        summary="test rationale",
        rejected_prs=tuple(rejected_prs or ()),
    )


class _FakeGH:
    def __init__(self, *, diff_files: list[str], issue_comments: list[dict] | None = None) -> None:
        self.diff_files = list(diff_files)
        self.issue_comments = list(issue_comments or [])
        self.ejected_calls: list[tuple[int, str]] = []
        self.run_calls: list[list[str]] = []

    def _run(self, argv: list[str], cwd: str | None = None) -> str:
        self.run_calls.append(list(argv))
        if "--name-only" in argv:
            return "\x00".join(self.diff_files) + ("\x00" if self.diff_files else "")
        if "--stat" in argv:
            return f" {len(self.diff_files)} file(s) changed\n"
        return ""

    def _run_with_transient_retry(self, argv: list[str]) -> str:
        return json.dumps([self.issue_comments])

    def eject_pr(self, pr_num: int, reason: str) -> None:
        self.ejected_calls.append((pr_num, reason))

    def get_check_runs(self, sha: str) -> list[dict]:
        return []


class TestOwnerGateCCRefactor(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmpdir = self._tmp.name
        self.db_path = Path(self.tmpdir) / "sessions.sqlite3"
        self.db_path.write_text("", encoding="utf-8")
        self.main_sha = "a" * 40
        self.base_sha = "b" * 40
        self.good_sha = "c" * 40
        self.rebuilt_sha = "d" * 40

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_cmd_path_approves_stage1_and_stage2_with_worker_session_extraction(self) -> None:
        gh = _FakeGH(diff_files=["scripts/ci/foo.py"])
        pr1 = _make_pr(
            101,
            worker_session="worker-sess-101",
            extra_comments=["<!-- AIMBA_REVIEW_EVIDENCE: {not-json} -->", '<!-- AIMBA_REVIEW_EVIDENCE: ["list"] -->'],
        )
        mod_ap = _make_approval("B", self.good_sha, session_id="22222222-2222-4222-8222-222222222222")
        chief_ap = _make_approval("A", self.good_sha, session_id="33333333-3333-4333-8333-333333333333")
        seen_forbidden_chief: list[str] = []

        def fake_stage1(**kwargs):
            self.assertEqual(kwargs["base_forbidden_sessions"], ["worker-sess-101"])
            return [("B", mod_ap, None)]

        def fake_chief(**kwargs):
            seen_forbidden_chief.extend(kwargs["forbidden_sessions"])
            return chief_ap, None

        with (
            mock.patch.object(ra, "load_release_owners_from_git", return_value={"owners": {}}),
            mock.patch.object(ra, "resolve_impacted_owners", return_value=(["B"], "A")),
            mock.patch.object(ra, "build_owner_review_prompt", side_effect=lambda *_a, **kw: f"prompt:{kw.get('prior_module_approvals') is not None}"),
            mock.patch.object(gate, "dispatch_stage1_module_owners", side_effect=fake_stage1),
            mock.patch.object(gate, "eval_owner_via_cmd", side_effect=fake_chief),
            mock.patch.object(
                ra,
                "verify_all_owner_approvals",
                return_value=ra.ApprovalGateDecision(approved=True, reason="ok", rejected_prs=()),
            ),
        ):
            sha, accepted, decision, diags, owners, chief = gate.run_owner_approval_gate(
                gh,
                "oahcom/aimba-release-train",
                self.tmpdir,
                self.main_sha,
                self.base_sha,
                self.good_sha,
                "release/2026-12-11",
                "staging/2026-12-11",
                [],
                [pr1],
                ["pytest"],
                timeout_per_pr=60,
                chatgpt_eval_cmd="python3 fake_eval.py",
                approval_issue=None,
                session_db=str(self.db_path),
                push_staging_fn=lambda: None,
                wait_for_checks_fn=lambda *_a, **_k: (True, []),
                ejected=[],
            )
        self.assertEqual(sha, self.good_sha)
        self.assertEqual(accepted, [101])
        self.assertTrue(decision.approved)
        self.assertEqual(diags, [])
        self.assertEqual(owners, ["B"])
        self.assertEqual(chief, "A")
        self.assertEqual(seen_forbidden_chief, ["worker-sess-101", mod_ap.session_id])

    def test_missing_session_db_fails_closed_for_both_paths(self) -> None:
        gh = _FakeGH(diff_files=["scripts/ci/foo.py"])
        pr1 = _make_pr(101)
        missing_db = str(Path(self.tmpdir) / "does-not-exist.sqlite3")
        with (
            mock.patch.object(ra, "load_release_owners_from_git", return_value={"owners": {}}),
            mock.patch.object(ra, "resolve_impacted_owners", return_value=(["B"], "A")),
        ):
            with self.assertRaisesRegex(RuntimeError, "--chatgpt-eval-cmd requires a readable --session-db"):
                gate.run_owner_approval_gate(
                    gh,
                    "oahcom/aimba-release-train",
                    self.tmpdir,
                    self.main_sha,
                    self.base_sha,
                    self.good_sha,
                    "release/2026-12-11",
                    "staging/2026-12-11",
                    [],
                    [pr1],
                    ["pytest"],
                    timeout_per_pr=60,
                    chatgpt_eval_cmd="python3 fake_eval.py",
                    approval_issue=None,
                    session_db=missing_db,
                    push_staging_fn=lambda: None,
                    wait_for_checks_fn=lambda *_a, **_k: (True, []),
                    ejected=[],
                )
            with self.assertRaisesRegex(RuntimeError, "--approval-issue requires a readable --session-db"):
                gate.run_owner_approval_gate(
                    gh,
                    "oahcom/aimba-release-train",
                    self.tmpdir,
                    self.main_sha,
                    self.base_sha,
                    self.good_sha,
                    "release/2026-12-11",
                    "staging/2026-12-11",
                    [],
                    [pr1],
                    ["pytest"],
                    timeout_per_pr=60,
                    chatgpt_eval_cmd=None,
                    approval_issue=99,
                    session_db=missing_db,
                    push_staging_fn=lambda: None,
                    wait_for_checks_fn=lambda *_a, **_k: (True, []),
                    ejected=[],
                )

    def test_reject_integrated_pr_raises_fail_closed(self) -> None:
        gh = _FakeGH(diff_files=["scripts/ci/foo.py"])
        integrated = _make_pr(201)
        surviving = _make_pr(202)
        decision = ra.ApprovalGateDecision(approved=False, reason="bad integrated", rejected_prs=(201,))
        with (
            mock.patch.object(ra, "load_release_owners_from_git", return_value={"owners": {}}),
            mock.patch.object(ra, "resolve_impacted_owners", return_value=(["B"], "A")),
            mock.patch.object(ra, "verify_all_owner_approvals", return_value=decision),
        ):
            with self.assertRaisesRegex(RuntimeError, "already-integrated PR\\(s\\) #201"):
                gate.run_owner_approval_gate(
                    gh,
                    "oahcom/aimba-release-train",
                    self.tmpdir,
                    self.main_sha,
                    self.base_sha,
                    self.good_sha,
                    "release/2026-12-11",
                    "staging/2026-12-11",
                    [integrated],
                    [surviving],
                    ["pytest"],
                    timeout_per_pr=60,
                    chatgpt_eval_cmd=None,
                    approval_issue=None,
                    session_db=str(self.db_path),
                    push_staging_fn=lambda: None,
                    wait_for_checks_fn=lambda *_a, **_k: (True, []),
                    ejected=[],
                )

    def test_preserve_target_sha_returns_rejection_without_ejecting(self) -> None:
        gh = _FakeGH(diff_files=["scripts/ci/foo.py"])
        surviving = _make_pr(202)
        ejected: list[dict] = []
        decision = ra.ApprovalGateDecision(approved=False, reason="needs isolation", rejected_prs=(202,))
        with (
            mock.patch.object(ra, "load_release_owners_from_git", return_value={"owners": {}}),
            mock.patch.object(ra, "resolve_impacted_owners", return_value=(["B"], "A")),
            mock.patch.object(ra, "verify_all_owner_approvals", return_value=decision),
        ):
            sha, accepted, out_dec, _diags, _owners, _chief = gate.run_owner_approval_gate(
                gh,
                "oahcom/aimba-release-train",
                self.tmpdir,
                self.main_sha,
                self.base_sha,
                self.good_sha,
                "release/2026-12-11",
                "staging/2026-12-11",
                [],
                [surviving],
                ["pytest"],
                timeout_per_pr=60,
                chatgpt_eval_cmd=None,
                approval_issue=None,
                session_db=str(self.db_path),
                push_staging_fn=lambda: None,
                wait_for_checks_fn=lambda *_a, **_k: (True, []),
                ejected=ejected,
                preserve_target_sha=True,
            )
        self.assertEqual(sha, self.good_sha)
        self.assertEqual(accepted, [202])
        self.assertFalse(out_dec.approved)
        self.assertEqual(ejected, [])
        self.assertEqual(gh.ejected_calls, [])

    def test_reject_surviving_pr_ejects_rebuilds_and_reapproves(self) -> None:
        gh = _FakeGH(diff_files=["scripts/ci/foo.py"])
        pr_keep = _make_pr(301)
        pr_drop = _make_pr(302)
        ejected: list[dict] = []
        decisions = [
            ra.ApprovalGateDecision(approved=False, reason="drop 302", rejected_prs=(302,)),
            ra.ApprovalGateDecision(approved=True, reason="clean", rejected_prs=()),
        ]
        with (
            mock.patch.object(ra, "load_release_owners_from_git", return_value={"owners": {}}),
            mock.patch.object(ra, "resolve_impacted_owners", return_value=(["B"], "A")),
            mock.patch.object(ra, "verify_all_owner_approvals", side_effect=decisions),
            mock.patch.object(gate, "_sync_staging_branch", return_value=(self.rebuilt_sha, True)) as sync_mock,
        ):
            sha, accepted, out_dec, _diags, _owners, _chief = gate.run_owner_approval_gate(
                gh,
                "oahcom/aimba-release-train",
                self.tmpdir,
                self.main_sha,
                self.base_sha,
                self.good_sha,
                "release/2026-12-11",
                "staging/2026-12-11",
                [],
                [pr_keep, pr_drop],
                ["pytest"],
                timeout_per_pr=60,
                chatgpt_eval_cmd=None,
                approval_issue=None,
                session_db=str(self.db_path),
                push_staging_fn=lambda: None,
                wait_for_checks_fn=lambda *_a, **_k: (True, []),
                ejected=ejected,
            )
        self.assertEqual(sha, self.rebuilt_sha)
        self.assertEqual(accepted, [301])
        self.assertTrue(out_dec.approved)
        self.assertEqual(ejected, [{"number": 302, "reason": "drop 302"}])
        self.assertEqual(len(gh.ejected_calls), 1)
        self.assertEqual(gh.ejected_calls[0][0], 302)
        sync_mock.assert_called_once()

    def test_post_rebuild_ci_failure_resets_staging_and_stops(self) -> None:
        gh = _FakeGH(diff_files=["scripts/ci/foo.py"])
        integrated = _make_pr(400)
        pr_keep = _make_pr(401)
        pr_drop = _make_pr(402)
        ejected: list[dict] = []
        decision = ra.ApprovalGateDecision(approved=False, reason="drop 402", rejected_prs=(402,))
        sync_returns = [(self.rebuilt_sha, True), (self.base_sha, True)]
        with (
            mock.patch.object(ra, "load_release_owners_from_git", return_value={"owners": {}}),
            mock.patch.object(ra, "resolve_impacted_owners", return_value=(["B"], "A")),
            mock.patch.object(ra, "verify_all_owner_approvals", return_value=decision),
            mock.patch.object(gate, "_sync_staging_branch", side_effect=sync_returns) as sync_mock,
        ):
            sha, accepted, out_dec, _diags, _owners, _chief = gate.run_owner_approval_gate(
                gh,
                "oahcom/aimba-release-train",
                self.tmpdir,
                self.main_sha,
                self.base_sha,
                self.good_sha,
                "release/2026-12-11",
                "staging/2026-12-11",
                [integrated],
                [pr_keep, pr_drop],
                ["pytest"],
                timeout_per_pr=60,
                chatgpt_eval_cmd=None,
                approval_issue=None,
                session_db=str(self.db_path),
                push_staging_fn=lambda: None,
                wait_for_checks_fn=lambda *_a, **_k: (False, ["pytest"]),
                ejected=ejected,
            )
        self.assertEqual(sha, self.base_sha)
        self.assertEqual(accepted, [400])
        self.assertFalse(out_dec.approved)
        self.assertEqual(sync_mock.call_count, 2)
        self.assertEqual(sync_mock.call_args_list[1].args[5], [])

    def test_rebuild_failure_drops_surviving_prs_and_stops(self) -> None:
        gh = _FakeGH(diff_files=["scripts/ci/foo.py"])
        integrated = _make_pr(500)
        pr_keep = _make_pr(501)
        pr_drop = _make_pr(502)
        decision = ra.ApprovalGateDecision(approved=False, reason="drop 502", rejected_prs=(502,))
        ci_called = False

        def fail_if_called(*_a, **_k):
            nonlocal ci_called
            ci_called = True
            return True, []

        with (
            mock.patch.object(ra, "load_release_owners_from_git", return_value={"owners": {}}),
            mock.patch.object(ra, "resolve_impacted_owners", return_value=(["B"], "A")),
            mock.patch.object(ra, "verify_all_owner_approvals", return_value=decision),
            mock.patch.object(gate, "_sync_staging_branch", return_value=(self.base_sha, False)),
        ):
            sha, accepted, _dec, _diags, _owners, _chief = gate.run_owner_approval_gate(
                gh,
                "oahcom/aimba-release-train",
                self.tmpdir,
                self.main_sha,
                self.base_sha,
                self.good_sha,
                "release/2026-12-11",
                "staging/2026-12-11",
                [integrated],
                [pr_keep, pr_drop],
                ["pytest"],
                timeout_per_pr=60,
                chatgpt_eval_cmd=None,
                approval_issue=None,
                session_db=str(self.db_path),
                push_staging_fn=lambda: None,
                wait_for_checks_fn=fail_if_called,
                ejected=[],
            )
        self.assertEqual(sha, self.base_sha)
        self.assertEqual(accepted, [500])
        self.assertFalse(ci_called)

    def test_issue_path_records_sqlite_verify_diag_and_blocks_stage2(self) -> None:
        gh = _FakeGH(
            diff_files=["scripts/ci/foo.py"],
            issue_comments=[{"body": "owner-b-comment"}],
        )
        pr1 = _make_pr(601)
        mod_ap = _make_approval("B", self.good_sha, session_id="44444444-4444-4444-8444-444444444444")
        built_owners: list[str] = []

        def fake_prompt(_tmpdir, owner_id, _cfg, **_kw):
            built_owners.append(owner_id)
            return f"prompt-{owner_id}"

        with (
            mock.patch.object(ra, "load_release_owners_from_git", return_value={"owners": {}}),
            mock.patch.object(ra, "resolve_impacted_owners", return_value=(["B"], "A")),
            mock.patch.object(ra, "build_owner_review_prompt", side_effect=fake_prompt),
            mock.patch.object(ra, "parse_owner_approval", return_value=(mod_ap, "ok")),
            mock.patch.object(
                ra,
                "verify_all_owner_approvals",
                return_value=ra.ApprovalGateDecision(approved=False, reason="missing B", rejected_prs=()),
            ),
        ):
            _sha, _acc, decision, diags, _owners, _chief = gate.run_owner_approval_gate(
                gh,
                "oahcom/aimba-release-train",
                self.tmpdir,
                self.main_sha,
                self.base_sha,
                self.good_sha,
                "release/2026-12-11",
                "staging/2026-12-11",
                [],
                [pr1],
                ["pytest"],
                timeout_per_pr=60,
                chatgpt_eval_cmd=None,
                approval_issue=77,
                session_db=str(self.db_path),
                push_staging_fn=lambda: None,
                wait_for_checks_fn=lambda *_a, **_k: (True, []),
                ejected=[],
                verify_owner_session_fn=lambda *_a, **_k: (False, "prompt_hash_mismatch"),
            )
        self.assertFalse(decision.approved)
        self.assertEqual(built_owners, ["B"])
        self.assertEqual(len(diags), 1)
        self.assertEqual(diags[0]["source"], "approval_issue")
        self.assertEqual(diags[0]["phase"], "sqlite_verify")
        self.assertEqual(diags[0]["reason"], "prompt_hash_mismatch")


class TestUnifiedOutcomeUnknownRetryResolver(unittest.TestCase):
    def test_dispatch_resolver_env_and_boundaries(self) -> None:
        self.assertEqual(disp._resolve_outcome_unknown_retries({}), 2)
        self.assertEqual(disp._resolve_outcome_unknown_retries({"AIMBA_DISPATCH_OUTCOME_UNKNOWN_RETRIES": ""}), 2)
        self.assertEqual(disp._resolve_outcome_unknown_retries({"AIMBA_DISPATCH_OUTCOME_UNKNOWN_RETRIES": "   "}), 2)
        self.assertEqual(disp._resolve_outcome_unknown_retries({"AIMBA_DISPATCH_OUTCOME_UNKNOWN_RETRIES": "0"}), 0)
        self.assertEqual(disp._resolve_outcome_unknown_retries({"AIMBA_DISPATCH_OUTCOME_UNKNOWN_RETRIES": "5"}), 5)
        for bad in ("-1", "6", "abc", "1.5", 3):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                disp._resolve_outcome_unknown_retries({"AIMBA_DISPATCH_OUTCOME_UNKNOWN_RETRIES": bad})  # type: ignore[dict-item]

    def test_release_approval_resolver_explicit_and_env_boundaries(self) -> None:
        for valid in (0, 1, 2, 5):
            self.assertEqual(ra._resolve_outcome_unknown_retries(valid), valid)
        for bad_explicit in (-1, 6, True, False, 1.5, "2"):
            with self.subTest(explicit=bad_explicit), self.assertRaises(ValueError):
                ra._resolve_outcome_unknown_retries(bad_explicit)  # type: ignore[arg-type]
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(ra._resolve_outcome_unknown_retries(None), 2)
        with mock.patch.dict(os.environ, {"AIMBA_OWNER_EVAL_OUTCOME_UNKNOWN_RETRIES": "4"}, clear=True):
            self.assertEqual(ra._resolve_outcome_unknown_retries(None), 4)
        for bad_env in ("", " ", "-1", "6", "nan"):
            with self.subTest(env=bad_env), mock.patch.dict(
                os.environ, {"AIMBA_OWNER_EVAL_OUTCOME_UNKNOWN_RETRIES": bad_env}, clear=True
            ):
                with self.assertRaisesRegex(ValueError, "AIMBA_OWNER_EVAL_OUTCOME_UNKNOWN_RETRIES"):
                    ra._resolve_outcome_unknown_retries(None)

    def test_factory_builds_independent_resolvers(self) -> None:
        env_resolver = rtc.make_outcome_unknown_retry_resolver(
            env_var="CUSTOM_ENV_RETRIES", default=1, max_retries=3, allow_blank_default=True, accepts_env=True
        )
        self.assertEqual(env_resolver({}), 1)
        self.assertEqual(env_resolver({"CUSTOM_ENV_RETRIES": ""}), 1)
        self.assertEqual(env_resolver({"CUSTOM_ENV_RETRIES": "3"}), 3)
        with self.assertRaises(ValueError):
            env_resolver({"CUSTOM_ENV_RETRIES": "4"})


class TestStructuralGuards(unittest.TestCase):
    def test_owner_gate_cc_and_line_budget(self) -> None:
        ci_dir = Path(__file__).resolve().parent
        for fname, max_lines in (
            ("release_train_owner_gate.py", 600),
            ("release_train_owner_gate_collectors.py", 800),
        ):
            path = ci_dir / fname
            src = path.read_text(encoding="utf-8")
            lines = src.splitlines()
            self.assertLess(len(lines), max_lines, f"{fname} has {len(lines)} lines (must be < {max_lines})")
            tree = ast.parse(src, filename=str(path))
            for node in tree.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    self.assertLessEqual(
                        _ast_cc(node),
                        20,
                        f"{fname}:{node.name} CC={_ast_cc(node)} exceeds 20",
                    )

    def test_no_duplicate_resolve_outcome_unknown_retries_defs_and_prod_line_cap(self) -> None:
        ci_dir = Path(__file__).resolve().parent
        dup_defs: list[str] = []
        oversized_prod: list[tuple[str, int]] = []
        for py in sorted(ci_dir.glob("*.py")):
            if py.name.startswith("test_"):
                continue
            text = py.read_text(encoding="utf-8")
            line_count = len(text.splitlines())
            if line_count >= 1000:
                oversized_prod.append((py.name, line_count))
            tree = ast.parse(text, filename=str(py))
            for node in ast.walk(tree):
                if isinstance(node, ast.FunctionDef) and node.name == "_resolve_outcome_unknown_retries":
                    dup_defs.append(py.name)
        self.assertEqual(dup_defs, [], f"Duplicate _resolve_outcome_unknown_retries defs: {dup_defs}")
        self.assertEqual(oversized_prod, [], f"Oversized production files >= 1000 lines: {oversized_prod}")


if __name__ == "__main__":
    unittest.main()

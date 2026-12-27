"""Behavior-contract tests for pr_owner_gate and Wave 1B 5-module architecture invariants."""
from __future__ import annotations

import ast
import importlib
import unittest
from pathlib import Path
from types import SimpleNamespace

from scripts.ci import owner_gate_state as ogs
from scripts.ci._release_train_turbo_helpers import DigestCheckResult
from scripts.ci import owner_verdict as ov
from scripts.ci import pr_owner_gate as pog

CI_DIR = Path(__file__).resolve().parent
WAVE1B_MODULES = (
    "owner_scope_roster",
    "owner_rejection",
    "owner_verdict",
    "owner_gate_state",
    "pr_owner_gate",
)
DELETED_LEGACY_MODULES = (
    "release_approval",
    "release_approval_dispatch",
    "release_approval_roster",
    "_release_approval_body_conflict",
    "_release_approval_config",
    "_release_approval_fence",
    "_release_approval_text_norm",
    "_release_approval_verdict",
    "release_train_owner_scope",
    "release_train_owner_rejection",
    "release_train_owner_state",
    "release_train_owner_state_helpers",
    "_release_train_owner_scope_reuse",
    "release_train_owner_dispatch",
    "_release_train_pr_owner_gate_gh",
    "_release_train_owner_gate_concurrency",
    "_release_train_owner_gate_state",
    "_release_train_owner_gate_scan_priority",
    "_release_train_owner_gate_stale_head",
    "release_train_owner_gate_collectors",
    "release_train_owner_gate",
    "release_train_pr_owner_gate",
)


class TestPrOwnerGateAndWave1BArchitecture(unittest.TestCase):
    def test_wave1b_five_modules_form_strict_acyclic_dag(self) -> None:
        mod_set = set(WAVE1B_MODULES)
        edges: dict[str, set[str]] = {m: set() for m in mod_set}
        for m in WAVE1B_MODULES:
            tree = ast.parse((CI_DIR / f"{m}.py").read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        base = alias.name.split(".")[-1]
                        if base in mod_set and base != m:
                            edges[m].add(base)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    base = node.module.split(".")[-1]
                    if base in mod_set and base != m:
                        edges[m].add(base)

        visiting: set[str] = set()
        visited: set[str] = set()

        def dfs(u: str) -> None:
            visiting.add(u)
            for v in edges[u]:
                self.assertNotIn(v, visiting, f"Cycle detected: {u} -> {v}")
                if v not in visited:
                    dfs(v)
            visiting.remove(u)
            visited.add(u)

        for m in WAVE1B_MODULES:
            if m not in visited:
                dfs(m)

    def test_deleted_legacy_modules_are_absent_and_unimported_in_prod(self) -> None:
        for legacy in DELETED_LEGACY_MODULES:
            self.assertFalse((CI_DIR / f"{legacy}.py").exists(), f"Legacy shim still exists: {legacy}.py")

        legacy_set = set(DELETED_LEGACY_MODULES)
        for py in sorted(CI_DIR.glob("*.py")):
            if py.name.startswith("test_"):
                continue
            tree = ast.parse(py.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[-1], legacy_set, f"{py.name} imports {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[-1], legacy_set, f"{py.name} imports {node.module}")

    def test_pr_scan_priority_key_orders_high_priority_and_deprioritizes_dnm(self) -> None:
        pr_normal = {"number": 200, "labels": [], "isDraft": False, "mergeable": "MERGEABLE", "createdAt": "2026-12-16T01:00:00Z"}
        pr_p0 = {"number": 201, "labels": [{"name": ogs.P0_HOTFIX_LABEL}], "isDraft": False, "mergeable": "MERGEABLE", "createdAt": "2026-12-16T02:00:00Z"}
        pr_dnm = {"number": 202, "labels": [{"name": "do-not-merge"}], "isDraft": False, "mergeable": "MERGEABLE", "createdAt": "2026-12-16T00:30:00Z"}
        pr_conflict = {"number": 203, "labels": [], "isDraft": False, "mergeable": "CONFLICTING", "createdAt": "2026-12-16T00:45:00Z"}

        def _verify_hotfix(_repo: str, pr_num: int, _label: str, _trusted: frozenset[str]) -> tuple[bool, str]:
            return (pr_num == 201, "verified_hotfix" if pr_num == 201 else "denied")

        ordered = [
            p["number"]
            for p in sorted(
                [pr_dnm, pr_conflict, pr_normal, pr_p0],
                key=lambda pr: pog.pr_scan_priority_key(pr, hotfix_verifier_fn=_verify_hotfix),
            )
        ]
        self.assertLess(ordered.index(201), ordered.index(200))
        self.assertLess(ordered.index(200), ordered.index(202))

    def test_dual_path_import_module_identity(self) -> None:
        bare_rej = importlib.import_module("owner_rejection")
        pkg_rej = importlib.import_module("scripts.ci.owner_rejection")
        bare_ver = importlib.import_module("owner_verdict")
        pkg_ver = importlib.import_module("scripts.ci.owner_verdict")
        bare_ros = importlib.import_module("owner_scope_roster")
        pkg_ros = importlib.import_module("scripts.ci.owner_scope_roster")
        self.assertIs(bare_rej.ReplayConflictError, pkg_rej.ReplayConflictError)
        self.assertIs(bare_ver.OwnerApproval, pkg_ver.OwnerApproval)
        self.assertIs(bare_ros, pkg_ros)

    def test_verify_issue_owner_comments_fail_closed_and_accepts_verified_approve(self) -> None:
        sha = "d" * 40
        sid = "55555555-5555-4555-8555-555555555555"
        good_body = (
            "All good.\n\n"
            "AIMBA_MAIN_PROMOTION_APPROVAL:\n"
            "owner: B\n"
            f"release_sha: {sha}\n"
            f"session_id: {sid}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: verified diff and tests cleanly\n"
        )
        diags: list[dict] = []

        verified = pog.verify_issue_owner_comments(
            [{"body": good_body}],
            owner_id="B",
            stage="module",
            round_num=1,
            last_good_sha=sha,
            session_db="/tmp/unused.sqlite3",
            expected_prompt_sha="0" * 64,
            verify_owner_session_fn=lambda *a, **kw: (True, "ok"),
            approval_diagnostics=diags,
        )
        self.assertEqual(len(verified), 1)
        self.assertEqual(verified[0].verdict, ov.VERDICT_APPROVE)

        # When session verifier rejects, result must fail closed to UNKNOWN
        diags_fail: list[dict] = []
        rejected_verify = pog.verify_issue_owner_comments(
            [{"body": good_body}],
            owner_id="B",
            stage="module",
            round_num=1,
            last_good_sha=sha,
            session_db="/tmp/unused.sqlite3",
            expected_prompt_sha="0" * 64,
            verify_owner_session_fn=lambda *a, **kw: (False, "session_not_found"),
            approval_diagnostics=diags_fail,
        )
        self.assertTrue(all(v.verdict == ov.VERDICT_UNKNOWN for v in rejected_verify))
        self.assertTrue(len(diags_fail) >= 1)

    def test_stale_head_receipt_handler_triggers_fresh_run_on_head_mismatch(self) -> None:
        executed: list[int] = []
        latest = SimpleNamespace(status="passed", head="f" * 40, run_number=1, verdict="APPROVE")
        res = pog.handle_stale_passed_or_bypassed_receipt(
            repo="oahcom/AiMemoryBrainArchitecture",
            pr={"number": 333, "labels": []},
            pr_number=333,
            head_sha="e" * 40,
            comments=[],
            latest=latest,
            run_count=1,
            trusted_logins=frozenset({"oahcom"}),
            max_runs=2,
            retry_label="owner-gate-retry",
            cycle_deadline=None,
            clock_fn=None,
            has_explicit_retry_trigger_fn=lambda *a, **kw: True,
            remove_retry_label_fn=lambda *a, **kw: None,
            safe_remove_retry_label_fn=lambda *a, **kw: None,
            try_reserve_attempt_fn=lambda *a, **kw: True,
            execute_reserved_run_fn=lambda run_num: (executed.append(run_num) or True, {"action": "ran", "run": run_num}),
            make_transient_rollback_action_fn=lambda *a, **kw: {"action": "rollback"},
            pre_dispatch_budget_error_cls=RuntimeError,
            action_cls=lambda **kw: kw,
        )
        self.assertEqual(executed, [2])
        self.assertEqual(res["action"], "ran")

    def test_stale_head_receipt_handler_boundaries(self) -> None:
        cases = [
            ("passed_no_trigger", "passed", 1, 2, False, False, False, "awaiting_explicit_retry", 0, 0),
            ("passed_cap_no_trigger", "passed", 2, 2, False, False, False, "attempt_already_recorded", 0, 0),
            ("passed_cap_with_trigger", "passed", 2, 2, True, True, False, "attempt_already_recorded", 1, 0),
            ("auto_bypass_no_trigger", "auto_bypassed", 2, 2, False, False, True, "awaiting_explicit_retry", 0, 0),
            ("auto_bypass_cap_reissue", "auto_bypassed", 2, 2, True, True, True, "reissued_bypass", 1, 1),
        ]
        for name, status, run_count, max_runs, has_trig, has_lbl, with_reissue, want_act, want_rm, want_re in cases:
            with self.subTest(case=name):
                removed: list[int] = []
                reissued: list[int] = []
                pr = {"number": 334, "labels": [{"name": "owner-gate-retry"}] if has_lbl else []}
                latest = SimpleNamespace(status=status, head="f" * 40, run_number=run_count, verdict="APPROVE")
                res = pog.handle_stale_passed_or_bypassed_receipt(
                    repo="oahcom/AiMemoryBrainArchitecture",
                    pr=pr,
                    pr_number=334,
                    head_sha="e" * 40,
                    comments=[],
                    latest=latest,
                    run_count=run_count,
                    trusted_logins=frozenset({"oahcom"}),
                    max_runs=max_runs,
                    retry_label="owner-gate-retry",
                    cycle_deadline=None,
                    clock_fn=None,
                    has_explicit_retry_trigger_fn=lambda *a, **kw: has_trig,
                    remove_retry_label_fn=lambda _r, n: removed.append(n),
                    safe_remove_retry_label_fn=lambda fn, r, n: fn(r, n),
                    try_reserve_attempt_fn=lambda *a, **kw: True,
                    execute_reserved_run_fn=lambda rn: (False, {"action": "ran", "run": rn}),
                    make_transient_rollback_action_fn=lambda *a, **kw: {"action": "rollback"},
                    pre_dispatch_budget_error_cls=RuntimeError,
                    action_cls=lambda **kw: kw,
                    reissue_auto_bypass_fn=(
                        (lambda: (reissued.append(1) or {"action": "reissued_bypass"})) if with_reissue else None
                    ),
                )
                self.assertEqual(res["action"], want_act)
                self.assertEqual(len(removed), want_rm)
                self.assertEqual(len(reissued), want_re)

    def test_verify_issue_owner_comments_fenced_conflict_trailing_and_malformed_diagnostics(self) -> None:
        sha = "d" * 40
        sid = "55555555-5555-4555-8555-555555555555"
        approve_block = (
            "AIMBA_MAIN_PROMOTION_APPROVAL:\n"
            "owner: B\n"
            f"release_sha: {sha}\n"
            f"session_id: {sid}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: verified diff and tests cleanly across module\n"
        )
        reject_block = (
            "AIMBA_MAIN_PROMOTION_APPROVAL:\n"
            "owner: B\n"
            f"release_sha: {sha}\n"
            f"session_id: {sid}\n"
            "verdict: REJECT\n"
            "rejected_prs: #4230\n"
            "summary: found regression in scripts/ci/owner_verdict.py\n"
        )

        # 1. Unfenced APPROVE + fenced REJECT must Fail-Closed before verify_owner_session_fn is called
        verify_calls: list[str] = []
        diags_conflict: list[dict] = []
        conflict_res = pog.verify_issue_owner_comments(
            [{"body": f"{approve_block}\n\n```text\n{reject_block}```\n"}],
            owner_id="B",
            stage="module",
            round_num=1,
            last_good_sha=sha,
            session_db="/tmp/unused.sqlite3",
            expected_prompt_sha="0" * 64,
            verify_owner_session_fn=lambda *a, **kw: (verify_calls.append(a[1]) or (True, "ok")),
            approval_diagnostics=diags_conflict,
        )
        self.assertEqual(verify_calls, [])
        self.assertEqual(len(conflict_res), 1)
        self.assertEqual(conflict_res[0].verdict, ov.VERDICT_UNKNOWN)
        self.assertEqual(conflict_res[0].bug_code, ov.BUG_CODE_CONFLICTING_VERDICT)
        self.assertEqual(len(diags_conflict), 1)
        self.assertEqual(diags_conflict[0]["bug_code"], ov.BUG_CODE_CONFLICTING_VERDICT)

        # 2. Valid trailing fenced APPROVE and REJECT extract session_id and invoke verify_owner_session_fn
        for verdict_label, block, want_verdict in (
            ("trailing_fenced_approve", approve_block, ov.VERDICT_APPROVE),
            ("trailing_fenced_reject", reject_block, ov.VERDICT_REJECT),
        ):
            with self.subTest(trailing_case=verdict_label):
                seen_sids: list[str] = []
                diags_ok: list[dict] = []
                res = pog.verify_issue_owner_comments(
                    [{"body": f"Review summary.\n\n```yaml\n{block}```\n"}],
                    owner_id="B",
                    stage="module",
                    round_num=1,
                    last_good_sha=sha,
                    session_db="/tmp/unused.sqlite3",
                    expected_prompt_sha="0" * 64,
                    verify_owner_session_fn=lambda _db, s, *_a, **_kw: (seen_sids.append(s) or True, "ok"),
                    approval_diagnostics=diags_ok,
                )
                self.assertEqual(seen_sids, [sid])
                self.assertEqual(len(res), 1)
                self.assertEqual(res[0].verdict, want_verdict)
                self.assertEqual(res[0].session_id, sid)
                self.assertEqual(diags_ok, [])

        # 3. Malformed trailing fenced comment targeting same (owner_id, last_good_sha) must not be swallowed
        malformed_trailing = (
            "Review summary.\n\n```yaml\n"
            "AIMBA_MAIN_PROMOTION_APPROVAL:\n"
            "owner: B\n"
            f"release_sha: {sha}\n"
            f"session_id: {sid}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: lgtm\n"
            "```\n"
        )
        diags_malformed: list[dict] = []
        malformed_res = pog.verify_issue_owner_comments(
            [{"body": malformed_trailing}],
            owner_id="B",
            stage="module",
            round_num=1,
            last_good_sha=sha,
            session_db="/tmp/unused.sqlite3",
            expected_prompt_sha="0" * 64,
            verify_owner_session_fn=lambda *a, **kw: (True, "ok"),
            approval_diagnostics=diags_malformed,
        )
        self.assertEqual(len(malformed_res), 1)
        self.assertEqual(malformed_res[0].verdict, ov.VERDICT_UNKNOWN)
        self.assertEqual(malformed_res[0].bug_code, ov.BUG_CODE_MALFORMED_APPROVAL_BLOCK)
        self.assertEqual(len(diags_malformed), 1)
        self.assertEqual(diags_malformed[0]["bug_code"], ov.BUG_CODE_MALFORMED_APPROVAL_BLOCK)


    def test_default_run_owner_review_and_preflight_fallback_produce_nonzero_diff_bytes(self) -> None:
        import contextlib as _contextlib
        import io as _io
        import json as _json
        import shutil as _shutil
        import subprocess as _subprocess
        import tempfile as _tempfile
        from unittest import mock as _mock
        from scripts.ci import pr_preflight_cli

        repo_prompts = Path(__file__).resolve().parents[2] / "14-ai-development" / "prompts"
        with _tempfile.TemporaryDirectory(prefix="aimba-owner-diff-") as td:
            root = Path(td)
            bare = root / "origin.git"
            work = root / "work"
            _subprocess.run(["git", "init", "--bare", str(bare)], check=True, capture_output=True)
            _subprocess.run(["git", "init", "-b", "main", str(work)], check=True, capture_output=True)
            _subprocess.run(["git", "config", "user.name", "Owner Gate Test"], cwd=work, check=True)
            _subprocess.run(["git", "config", "user.email", "owner-gate@example.invalid"], cwd=work, check=True)
            _shutil.copytree(repo_prompts, work / "14-ai-development" / "prompts")
            target = work / "scripts" / "ci" / "sample_gate_target.py"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("VALUE = 1\n", encoding="utf-8")
            _subprocess.run(["git", "add", "."], cwd=work, check=True)
            _subprocess.run(["git", "commit", "-m", "base"], cwd=work, check=True, capture_output=True)
            base_sha = _subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=work, text=True, capture_output=True, check=True
            ).stdout.strip()
            _subprocess.run(["git", "remote", "add", "origin", str(bare)], cwd=work, check=True)
            _subprocess.run(["git", "push", "origin", "main"], cwd=work, check=True, capture_output=True)
            _subprocess.run(["git", "checkout", "-b", "pr-branch"], cwd=work, check=True, capture_output=True)
            target.write_text("VALUE = 2\nEXTRA = 'real-change'\n", encoding="utf-8")
            _subprocess.run(["git", "add", "."], cwd=work, check=True)
            _subprocess.run(["git", "commit", "-m", "feat: real change"], cwd=work, check=True, capture_output=True)
            head_sha = _subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=work, text=True, capture_output=True, check=True
            ).stdout.strip()
            _subprocess.run(["git", "push", "origin", f"{head_sha}:refs/pull/401/head"], cwd=work, check=True, capture_output=True)

            captured_plans: list[dict] = []

            def _fake_dispatch(plan: dict, **_kw) -> dict:
                captured_plans.append(plan)
                return {
                    k: {"returncode": 0, "validation_ok": True, "verdict": "APPROVE", "summary": "ok"}
                    for k in plan.get("prompts", {})
                }

            def _parse_scope_metrics(stderr_text: str) -> list[dict]:
                prefix = "[release-train] domain prompt scope: "
                out: list[dict] = []
                for line in stderr_text.splitlines():
                    if prefix in line:
                        out.append(_json.loads(line.split(prefix, 1)[1]))
                return out

            pr = {
                "number": 401,
                "title": "PR #401",
                "headRefOid": head_sha,
                "baseRefOid": base_sha,
                "baseRefName": "main",
                "labels": [],
                "isDraft": False,
            }
            err_gate = _io.StringIO()
            with _mock.patch("scripts.ci._pr_owner_gate_dispatch.wait_for_baseline_digest", return_value=DigestCheckResult(True, "ok", head_sha=base_sha)), \
                 _mock.patch.object(pog, "_gh_api_paginate_list", return_value=[{"filename": "scripts/ci/sample_gate_target.py"}]), \
                 _mock.patch.object(pr_preflight_cli, "dispatch_preflight_prompts", side_effect=_fake_dispatch), \
                 _contextlib.redirect_stderr(err_gate):
                outcome = pog._default_run_owner_review(
                    "oahcom/AiMemoryBrainArchitecture",
                    pr,
                    eval_cmd="echo ok",
                    repo_root=work,
                    session_db=root / "nonexistent.db",
                )
            self.assertEqual(outcome.status, "passed")
            self.assertEqual(len(captured_plans), 1)
            prompts = captured_plans[0].get("prompts") or {}
            self.assertTrue(prompts)
            gate_metrics = _parse_scope_metrics(err_gate.getvalue())
            self.assertEqual(len(gate_metrics), len(prompts))
            for m in gate_metrics:
                self.assertGreater(int(m["raw_diff_bytes"]), 0)
                self.assertGreater(int(m["scoped_diff_bytes"]), 0)

            err_direct = _io.StringIO()
            with _contextlib.redirect_stderr(err_direct):
                direct_plan = pr_preflight_cli.build_preflight_plan(
                    repo="oahcom/AiMemoryBrainArchitecture",
                    repo_root=work,
                    pr_number=401,
                    base_sha=base_sha,
                    head_sha=head_sha,
                    changed_files=["scripts/ci/sample_gate_target.py"],
                    diff_summary="",
                    layer="2",
                )
            self.assertTrue(direct_plan.get("prompts"))
            direct_metrics = _parse_scope_metrics(err_direct.getvalue())
            self.assertEqual(len(direct_metrics), len(direct_plan["prompts"]))
            for m in direct_metrics:
                self.assertGreater(int(m["raw_diff_bytes"]), 0)
                self.assertGreater(int(m["scoped_diff_bytes"]), 0)

    def test_diff_summary_evidence_failure_fail_closed_blocks_dispatch(self) -> None:
        import shutil as _shutil
        import subprocess as _subprocess
        import tempfile as _tempfile
        from unittest import mock as _mock
        from scripts.ci import pr_preflight_cli

        repo_prompts = Path(__file__).resolve().parents[2] / "14-ai-development" / "prompts"
        with _tempfile.TemporaryDirectory(prefix="aimba-owner-diff-failclosed-") as td:
            root = Path(td)
            bare = root / "origin.git"
            work = root / "work"
            _subprocess.run(["git", "init", "--bare", str(bare)], check=True, capture_output=True)
            _subprocess.run(["git", "init", "-b", "main", str(work)], check=True, capture_output=True)
            _subprocess.run(["git", "config", "user.name", "Owner Gate Test"], cwd=work, check=True)
            _subprocess.run(["git", "config", "user.email", "owner-gate@example.invalid"], cwd=work, check=True)
            _shutil.copytree(repo_prompts, work / "14-ai-development" / "prompts")
            target = work / "scripts" / "ci" / "sample_gate_target.py"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("VALUE = 1\n", encoding="utf-8")
            _subprocess.run(["git", "add", "."], cwd=work, check=True)
            _subprocess.run(["git", "commit", "-m", "base"], cwd=work, check=True, capture_output=True)
            base_sha = _subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=work, text=True, capture_output=True, check=True
            ).stdout.strip()
            _subprocess.run(["git", "remote", "add", "origin", str(bare)], cwd=work, check=True)
            _subprocess.run(["git", "push", "origin", "main"], cwd=work, check=True, capture_output=True)

            # Normal PR commit (valid merge-base) for git diff --stat failure case
            _subprocess.run(["git", "checkout", "-b", "pr-valid"], cwd=work, check=True, capture_output=True)
            target.write_text("VALUE = 2\n", encoding="utf-8")
            _subprocess.run(["git", "add", "."], cwd=work, check=True)
            _subprocess.run(["git", "commit", "-m", "feat: valid pr"], cwd=work, check=True, capture_output=True)
            valid_head_sha = _subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=work, text=True, capture_output=True, check=True
            ).stdout.strip()
            _subprocess.run(["git", "push", "origin", f"{valid_head_sha}:refs/pull/403/head"], cwd=work, check=True, capture_output=True)

            # Orphan commit (no merge-base with base_sha)
            _subprocess.run(["git", "checkout", "--orphan", "pr-orphan"], cwd=work, check=True, capture_output=True)
            _subprocess.run(["git", "rm", "-rf", "."], cwd=work, check=True, capture_output=True)
            _shutil.copytree(repo_prompts, work / "14-ai-development" / "prompts")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("VALUE = 99\n", encoding="utf-8")
            _subprocess.run(["git", "add", "."], cwd=work, check=True)
            _subprocess.run(["git", "commit", "-m", "orphan commit"], cwd=work, check=True, capture_output=True)
            orphan_head_sha = _subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=work, text=True, capture_output=True, check=True
            ).stdout.strip()
            _subprocess.run(["git", "push", "origin", f"{orphan_head_sha}:refs/pull/402/head"], cwd=work, check=True, capture_output=True)
            _subprocess.run(["git", "checkout", "main"], cwd=work, check=True, capture_output=True)

            missing_sha = "deadbeef" * 5
            changed = ["scripts/ci/sample_gate_target.py"]

            # Case 1: No merge-base -> both _default_run_owner_review and build_preflight_plan fail closed
            pr_orphan = {
                "number": 402,
                "title": "PR #402 orphan",
                "headRefOid": orphan_head_sha,
                "baseRefOid": base_sha,
                "baseRefName": "main",
                "labels": [],
                "isDraft": False,
            }
            with _mock.patch("scripts.ci._pr_owner_gate_dispatch.wait_for_baseline_digest", return_value=DigestCheckResult(True, "ok", head_sha=base_sha)), \
                 _mock.patch.object(pog, "_gh_api_paginate_list", return_value=[{"filename": changed[0]}]), \
                 _mock.patch.object(pr_preflight_cli, "dispatch_preflight_prompts") as mock_dispatch:
                with self.assertRaises(ValueError):
                    pog._default_run_owner_review(
                        "oahcom/AiMemoryBrainArchitecture",
                        pr_orphan,
                        eval_cmd="echo ok",
                        repo_root=work,
                        session_db=root / "nonexistent.db",
                    )
                self.assertEqual(mock_dispatch.call_count, 0)

            with self.assertRaises(ValueError):
                pr_preflight_cli.build_preflight_plan(
                    repo="oahcom/AiMemoryBrainArchitecture",
                    repo_root=work,
                    pr_number=402,
                    base_sha=base_sha,
                    head_sha=orphan_head_sha,
                    changed_files=changed,
                    diff_summary="",
                    layer="2",
                )

            # Case 2: Invalid / non-existent 40-hex SHA in real git repo -> fail closed
            real_run = _subprocess.run

            def _allow_fetch_only(cmd, *args, **kwargs):
                if isinstance(cmd, (list, tuple)) and len(cmd) >= 2 and cmd[0] == "git" and cmd[1] == "fetch":
                    return _subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                return real_run(cmd, *args, **kwargs)

            pr_missing = {
                "number": 404,
                "title": "PR #404 missing sha",
                "headRefOid": missing_sha,
                "baseRefOid": base_sha,
                "baseRefName": "main",
                "labels": [],
                "isDraft": False,
            }
            with _mock.patch("scripts.ci._pr_owner_gate_dispatch.wait_for_baseline_digest", return_value=DigestCheckResult(True, "ok", head_sha=base_sha)), \
                 _mock.patch.object(pog, "_gh_api_paginate_list", return_value=[{"filename": changed[0]}]), \
                 _mock.patch.object(pog.subprocess, "run", side_effect=_allow_fetch_only), \
                 _mock.patch.object(pr_preflight_cli, "dispatch_preflight_prompts") as mock_dispatch:
                with self.assertRaises(ValueError):
                    pog._default_run_owner_review(
                        "oahcom/AiMemoryBrainArchitecture",
                        pr_missing,
                        eval_cmd="echo ok",
                        repo_root=work,
                        session_db=root / "nonexistent.db",
                    )
                self.assertEqual(mock_dispatch.call_count, 0)

            with self.assertRaises(ValueError):
                pr_preflight_cli.build_preflight_plan(
                    repo="oahcom/AiMemoryBrainArchitecture",
                    repo_root=work,
                    pr_number=404,
                    base_sha=base_sha,
                    head_sha=missing_sha,
                    changed_files=changed,
                    diff_summary="",
                    layer="2",
                )

            # Case 3: git diff --stat non-zero exit code -> fail closed
            def _fail_diff_stat(cmd, *args, **kwargs):
                if isinstance(cmd, (list, tuple)) and "diff" in cmd and "--stat" in cmd:
                    raise _subprocess.CalledProcessError(128, list(cmd), stderr="fatal: bad object")
                return real_run(cmd, *args, **kwargs)

            pr_valid = {
                "number": 403,
                "title": "PR #403 diff stat error",
                "headRefOid": valid_head_sha,
                "baseRefOid": base_sha,
                "baseRefName": "main",
                "labels": [],
                "isDraft": False,
            }
            with _mock.patch("scripts.ci._pr_owner_gate_dispatch.wait_for_baseline_digest", return_value=DigestCheckResult(True, "ok", head_sha=base_sha)), \
                 _mock.patch.object(pog, "_gh_api_paginate_list", return_value=[{"filename": changed[0]}]), \
                 _mock.patch.object(pr_preflight_cli.subprocess, "run", side_effect=_fail_diff_stat), \
                 _mock.patch.object(pr_preflight_cli, "dispatch_preflight_prompts") as mock_dispatch:
                with self.assertRaises(_subprocess.CalledProcessError):
                    pog._default_run_owner_review(
                        "oahcom/AiMemoryBrainArchitecture",
                        pr_valid,
                        eval_cmd="echo ok",
                        repo_root=work,
                        session_db=root / "nonexistent.db",
                    )
                self.assertEqual(mock_dispatch.call_count, 0)

            with _mock.patch.object(pr_preflight_cli.subprocess, "run", side_effect=_fail_diff_stat):
                with self.assertRaises(_subprocess.CalledProcessError):
                    pr_preflight_cli.build_preflight_plan(
                        repo="oahcom/AiMemoryBrainArchitecture",
                        repo_root=work,
                        pr_number=403,
                        base_sha=base_sha,
                        head_sha=valid_head_sha,
                        changed_files=changed,
                        diff_summary="",
                        layer="2",
                    )

            # Case 4: Pure in-memory non-git repo_root stays compatible in build_preflight_plan
            non_git = root / "non_git_workspace"
            non_git.mkdir(parents=True, exist_ok=True)
            with _mock.patch.object(pr_preflight_cli, "_git_diff_stat") as mock_diff_stat, \
                 _mock.patch.object(pr_preflight_cli, "build_owner_review_prompt", return_value="in-memory prompt"):
                in_memory_plan = pr_preflight_cli.build_preflight_plan(
                    repo="oahcom/AiMemoryBrainArchitecture",
                    repo_root=non_git,
                    pr_number=405,
                    base_sha="a" * 40,
                    head_sha="b" * 40,
                    changed_files=changed,
                    diff_summary="",
                    layer="2",
                )
            self.assertEqual(mock_diff_stat.call_count, 0)
            self.assertTrue(in_memory_plan.get("prompts"))


    def test_internal_code_errors_roll_back_attempt_instead_of_locking_failed_terminal(self) -> None:
        """Internal NameError/ImportError/AttributeError must not lock PR in failed_terminal."""
        import json as _json
        import tempfile as _tempfile
        with _tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_path = root / "attempts.json"
            pr = {
                "number": 4536,
                "title": "PR #4536",
                "headRefOid": "f" * 40,
                "baseRefOid": "1" * 40,
                "baseRefName": "release/2026-12-22",
                "labels": [],
                "isDraft": False,
                "isCrossRepository": False,
                "author": {"login": "oahcom"},
            }

            # Case 1: NameError during run_owner_review_fn rolls back reservation
            def _raise_name_error(*_args, **_kwargs):
                raise NameError("name 'strip_markdown_non_prose' is not defined")

            act = pog.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture",
                pr,
                comments=[],
                trusted_logins=["oahcom"],
                eval_cmd="echo ok",
                repo_root=root,
                attempt_state_path=state_path,
                run_owner_review_fn=_raise_name_error,
                post_comment_fn=lambda *a: None,
                rerun_pr_gate_fn=lambda *a, **kw: 0,
                remove_retry_label_fn=lambda *a: None,
            )
            self.assertEqual(act.action, "error")
            state = _json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(state.get("_attempt_meta", {}), {})
            self.assertEqual(state.get("oahcom/aimemorybrainarchitecture#4536", []), [])

            # Case 2: NameError during post_comment_fn rolls back reservation AND re-raises
            pr2 = dict(pr, headRefOid="e" * 40)
            def _pass_review(*_args, **_kwargs):
                return pog.OwnerReviewOutcome(status="passed", summary="ok")

            def _post_name_error(*_args, **_kwargs):
                raise NameError("name '_run_github_write_with_retry' is not defined")

            with self.assertRaises(NameError):
                pog.evaluate_pr_owner_gate(
                    "oahcom/AiMemoryBrainArchitecture",
                    pr2,
                    comments=[],
                    trusted_logins=["oahcom"],
                    eval_cmd="echo ok",
                    repo_root=root,
                    attempt_state_path=state_path,
                    run_owner_review_fn=_pass_review,
                    post_comment_fn=_post_name_error,
                    rerun_pr_gate_fn=lambda *a, **kw: 0,
                    remove_retry_label_fn=lambda *a: None,
                )
            state2 = _json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(state2.get("_attempt_meta", {}), {})
            self.assertEqual(state2.get("oahcom/aimemorybrainarchitecture#4536", []), [])

            # Case 3: Ordinary RuntimeError still records failed_terminal
            pr3 = dict(pr, headRefOid="d" * 40)
            def _raise_runtime(*_args, **_kwargs):
                raise RuntimeError("boom")

            act3 = pog.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture",
                pr3,
                comments=[],
                trusted_logins=["oahcom"],
                eval_cmd="echo ok",
                repo_root=root,
                attempt_state_path=state_path,
                run_owner_review_fn=_raise_runtime,
                post_comment_fn=lambda *a: None,
                rerun_pr_gate_fn=lambda *a, **kw: 0,
                remove_retry_label_fn=lambda *a: None,
            )
            self.assertEqual(act3.action, "error")
            state3 = _json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(len(state3.get("_attempt_meta", {})), 1)
            rec = next(iter(state3["_attempt_meta"].values()))
            self.assertEqual(rec.get("status"), "failed_terminal")


if __name__ == "__main__":
    unittest.main()

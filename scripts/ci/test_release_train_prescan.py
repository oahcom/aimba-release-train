"""Tests for Issue #63 Part 3 historical evidence prescan."""
from __future__ import annotations

import contextlib, io, json, os, subprocess, sys, tempfile, unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import release_train as rt, release_train_prescan as rtp
from release_train_evidence import verify_review_evidence
from release_train_integration import IntegrationAuditBlockedError
from release_train_integration_evidence import UnsupportedGitVersionError

BR = "release/2026-12-09"
S1, S2, S3, S4 = "1" * 40, "2" * 40, "3" * 40, "4" * 40


def _mk(sha: str, v: str = "APPROVE_2X") -> str:
    u = lambda d: f"{d*8}-{d*4}-{d*4}-{d*4}-{d*12}"
    return f"<!-- AIMBA_REVIEW_EVIDENCE: {json.dumps({'head_sha': sha, 'worker_session': 'w1', 'reviewer_1': u('1'), 'reviewer_2': u('2'), 'verdict': v})} -->"


def _meta(n: int, sha: str, comments: list[dict[str, str]], br: str = BR) -> dict:
    return {"number": n, "title": f"#{n}", "state": "MERGED", "mergedAt": "2026-12-09T06:00:00Z", "baseRefName": br, "headRefOid": sha, "mergeCommit": {"oid": sha}, "comments": comments, "labels": [], "statusCheckRollup": []}


def _verify(m: dict) -> tuple[bool, str]:
    return verify_review_evidence([str(c.get("body") or "") for c in (m.get("comments") or [])], str(m.get("headRefOid") or ""), pr_number=m.get("number"))


class PrescanUnitTests(unittest.TestCase):
    def test_full_scan_mixed_commits_no_early_exit(self) -> None:
        commits = [{"sha": s, "subject": f"c (#{3051 + i})"} for i, s in enumerate((S1, S2, S3, S4))]
        metas = {3051: _meta(3051, S1, []), 3052: _meta(3052, S2, [{"body": _mk(S2)}]), 3053: _meta(3053, S3, [{"body": _mk(S3, "REJECT")}])}
        fetch = lambda n: (_ for _ in ()).throw(RuntimeError("HTTP 502")) if n == 3054 else metas[n]
        rep = rtp.prescan_historical_commits(commits, fetch, _verify, integration_branch=BR)
        self.assertEqual((rep["status"], rep["blocked"], rep["total_commits"], rep["verified_count"], rep["unverified_count"]), ("blocked", True, 4, 1, 3))
        self.assertEqual([c["commit_sha"] for c in rep["commits"]], [S1, S2, S3, S4])
        self.assertEqual(rep["failure_categories"], {"api_or_audit_error": 1, "invalid_verdict": 1, "missing_evidence": 1})
        by = {c["commit_sha"]: c for c in rep["commits"]}
        self.assertTrue(by[S2]["evidence_complete"] and by[S2]["sha_bound"])
        self.assertEqual((by[S2]["verdict"], by[S3]["verdict"], by[S3]["failure_category"], by[S4]["failure_category"]), ("APPROVE_2X", "REJECT", "invalid_verdict", "api_or_audit_error"))

    def test_empty_and_oversized_backlog(self) -> None:
        noop = lambda _x: (True, "ok")
        empty = rtp.prescan_historical_commits([], noop, noop, integration_branch=BR)
        self.assertEqual((empty["status"], empty["blocked"], empty["total_commits"]), ("empty", False, 0))
        rtp.enforce_prescan_fail_closed(empty)
        commits = [{"sha": f"{i:040x}", "subject": f"c{i} (#{100 + i})"} for i in range(5)]
        am = mock.Mock(return_value=([], []))
        rep = rtp.prescan_historical_commits(commits, noop, noop, integration_branch=BR, audit_integrated_commits_fn=am, max_scan_commits=3)
        am.assert_not_called()
        self.assertEqual((rep["status"], rep["blocked"], rep["total_commits"], rep["failure_categories"]), ("blocked", True, 5, {"oversized_backlog": 1}))
        with self.assertRaises(IntegrationAuditBlockedError) as ctx:
            rtp.enforce_prescan_fail_closed(rep)
        self.assertEqual(ctx.exception.prescan_report["failure_categories"], {"oversized_backlog": 1})

    def test_api_errors_and_invalid_inputs_fail_closed(self) -> None:
        noop, c1, scan = (lambda _x: (True, "ok")), [{"sha": S1, "subject": "x (#1)"}], rtp.prescan_historical_commits
        for bc, bb, bl in (("bad", BR, 10), ([], "", 10), ([], BR, True), ([], BR, -1)):
            rep = scan(bc, noop, noop, integration_branch=bb, max_scan_commits=bl)
            self.assertEqual((rep["status"], rep["blocked"]), ("blocked", True))
        err = scan(c1, noop, noop, integration_branch=BR, audit_integrated_commits_fn=mock.Mock(side_effect=RuntimeError("rate limit")))
        self.assertEqual((err["blocked"], err["failure_categories"]), (True, {"api_or_audit_error": 1}))
        for bad_out in ("bad", ("ok", ""), (b"ok", b""), ([None], []), ([], [None])):
            r = scan(c1, noop, noop, integration_branch=BR, audit_integrated_commits_fn=lambda *_a, _o=bad_out, **_k: _o)
            self.assertEqual((r["status"], r["blocked"], r["failure_categories"]), ("blocked", True, {"api_or_audit_error": 1}))
            self.assertIn("invalid result tuple", r["scan_error"])
        with self.assertRaises(UnsupportedGitVersionError):
            scan(c1, noop, noop, integration_branch=BR, audit_integrated_commits_fn=mock.Mock(side_effect=UnsupportedGitVersionError("old")))

    def test_non_int_pr_missing_fields_and_artifact_emit(self) -> None:
        bad = rtp.build_prescan_report([{"sha": S1, "subject": "x"}], [], [{"pr_number": True, "reason": "bad"}, {"commit": None, "pr_number": "99", "reason": ""}], integration_branch=BR)
        u = bad["unverified_commits"]
        self.assertEqual((bad["blocked"], bad["unverified_count"], u[0]["pr_number"], u[1]["pr_number"], u[1]["failure_category"]), (True, 2, None, None, "unknown"))
        c = {"sha": S1, "subject": "ok (#10)"}
        ok_rep = rtp.build_prescan_report([c], [{"commit": c, "pr_number": 10, "pr_meta": _meta(10, S1, [{"body": _mk(S1)}])}], [], integration_branch=BR)
        err_buf = io.StringIO()
        with tempfile.TemporaryDirectory() as td:
            art = Path(td) / "sub" / "prescan.json"
            with mock.patch.dict(os.environ, {rtp.PRESCAN_ARTIFACT_ENV_VAR: str(art)}):
                summary = rtp.emit_prescan_report(ok_rep, stream=err_buf)
            self.assertEqual(summary["status"], "clean")
            self.assertIn("[release-train] history evidence prescan:", err_buf.getvalue())
            saved = json.loads(art.read_text(encoding="utf-8"))
            self.assertEqual((saved["verified_count"], saved["commits"][0]["verdict"]), (1, "APPROVE_2X"))


class PrescanCliTests(unittest.TestCase):
    def test_cli_outputs_full_history_prescan_on_block(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root, bare, work = Path(td), Path(td) / "o.git", Path(td) / "w"
            git = lambda d, *a: subprocess.run(["git", *a], cwd=d, check=True, text=True, capture_output=True).stdout.strip()
            git(root, "init", "--bare", "-b", "main", str(bare)); git(root, "clone", str(bare), str(work))
            git(work, "config", "user.name", "t"); git(work, "config", "user.email", "t@local")
            (work / "R.md").write_text("b\n", encoding="utf-8")
            git(work, "add", "."); git(work, "commit", "-m", "init"); git(work, "push", "origin", "main"); git(work, "checkout", "-b", BR)
            shas = []
            for f, msg in (("a.txt", "feat: missing (#3051)"), ("b.txt", "chore: direct")):
                (work / f).write_text(f, encoding="utf-8"); git(work, "add", "."); git(work, "commit", "-m", msg)
                shas.append(git(work, "rev-parse", "HEAD"))
            git(work, "push", "origin", BR)
            db = root / "s.sqlite3"; db.touch()
            real_run = rt.GitHubCLI._run; local_run = lambda gh, args, **kw: real_run(gh, [str(bare) if str(a).startswith("https://github.com/") else a for a in args], **kw)
            out_buf, err_buf = io.StringIO(), io.StringIO()
            rt_p = {"check_github_rate_limit_budget": None, "run_startup_drift_gate": None, "daily_release_branches": (BR, "release/2026-12-10"), "daily_release_tag": "v2026.12.09", "make_sqlite_session_verifier": lambda *_a, **_k: (True, "ok"), "load_required_checks": ("rt-gates",), "resolve_pr_number_by_commit_sha": None}
            gh_p = {"branch_exists": True, "tag_exists": False, "list_ready_prs": [], "list_open_prs_for_diagnostics": [], "set_branch_lock": None, "reconcile_main_protection": None, "reconcile_integration_release_protection": None, "get_pr_metadata_for_integration_audit": _meta(3051, shas[0], [])}
            with contextlib.ExitStack() as st:
                for obj, mp in ((rt, rt_p), (rt.GitHubCLI, gh_p)):
                    for k, v in mp.items():
                        st.enter_context(mock.patch.object(obj, k, return_value=v))
                st.enter_context(mock.patch.object(rt.GitHubCLI, "_run", new=local_run)); st.enter_context(contextlib.redirect_stdout(out_buf)); st.enter_context(contextlib.redirect_stderr(err_buf))
                rc = rt.main(["--repo", "oahcom/AiMemoryBrainArchitecture", "--lock-file", str(root / "t.lock"), "--status-file", str(root / "s.json"), "--session-db", str(db)])
            self.assertEqual(rc, 1)
            payload = json.loads(out_buf.getvalue()); p = payload["history_prescan"]
            self.assertEqual((payload["status"], len(payload["unverified_commits"]), p["total_commits"], p["unverified_count"]), ("blocked", 2, 2, 2))
            self.assertEqual(p["failure_categories"], {"missing_evidence": 1, "pr_association_failed": 1})
            self.assertEqual([c["commit_sha"] for c in p["unverified_commits"]], shas)
            self.assertIn("[release-train] history evidence prescan:", err_buf.getvalue())

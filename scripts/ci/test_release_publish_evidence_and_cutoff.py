"""Tests for canonical evidence publisher (Producer == Verifier) and non-retroactive schema cutoff."""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import publish_review_evidence as pub
import release_train_evidence as ev
import release_train_evidence as ie
import release_train_pr_gate as pr_gate
import release_train_selection as sel

WORKER_UUID = "11111111-1111-4111-8111-111111111111"
REV1_UUID = "22222222-2222-4222-8222-222222222222"
REV2_UUID = "33333333-3333-4333-8333-333333333333"
REPO = "oahcom/aimba-release-train"


def _init_git_repo(repo_dir: Path) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test Bot",
        "GIT_AUTHOR_EMAIL": "bot@example.com",
        "GIT_COMMITTER_NAME": "Test Bot",
        "GIT_COMMITTER_EMAIL": "bot@example.com",
    }
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=repo_dir, check=True, env=env)
    (repo_dir / "README.md").write_text("hello\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=repo_dir, check=True, env=env)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo_dir, check=True, env=env)
    return subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo_dir, check=True, capture_output=True, text=True
    ).stdout.strip()


def _create_so_mcp_db(
    db_path: Path,
    *,
    head_sha: str,
    pr_number: int = 75,
    repo: str = REPO,
    worker_id: str = WORKER_UUID,
    r1_id: str = REV1_UUID,
    r2_id: str = REV2_UUID,
    r1_reply: str = "Independent review 1 passed.\nEdge note: a --> b\nFinal Verdict: APPROVE\n",
    r2_reply: str = "Independent review 2 passed.\nZero P0/P1 findings.\nFinal Verdict: APPROVE\n",
    r1_prompt_override: str | None = None,
    r2_prompt_override: str | None = None,
    supersedes_sha: str | None = None,
) -> tuple[str, str]:
    archive_dir = db_path.parent / "archives"
    archive_dir.mkdir(parents=True, exist_ok=True)
    r1_archive = archive_dir / "r1.txt"
    r2_archive = archive_dir / "r2.txt"
    r1_archive.write_text(r1_reply, encoding="utf-8")
    r2_archive.write_text(r2_reply, encoding="utf-8")

    sup_line = f"\nSupersedes commit: {supersedes_sha}" if supersedes_sha else ""
    p1 = r1_prompt_override if r1_prompt_override is not None else (
        f"Adversarial review for {repo} PR #{pr_number} head {head_sha}.{sup_line}"
    )
    p2 = r2_prompt_override if r2_prompt_override is not None else (
        f"Independent six-dimension audit for {repo} PR #{pr_number} head {head_sha}.{sup_line}"
    )

    con = sqlite3.connect(str(db_path))
    try:
        con.execute(
            """
            CREATE TABLE chatgpt_jobs (
                job_id TEXT PRIMARY KEY,
                conversation_id TEXT,
                operation TEXT NOT NULL,
                status TEXT NOT NULL,
                arguments_json TEXT NOT NULL DEFAULT '{}',
                result_json TEXT
            )
            """
        )
        con.execute(
            """
            CREATE TABLE chatgpt_conversation_snapshots (
                conversation_id TEXT PRIMARY KEY,
                messages_json TEXT NOT NULL
            )
            """
        )
        if ev.UUID_SESSION_RE.fullmatch(worker_id):
            con.execute(
                "INSERT INTO chatgpt_jobs VALUES (?, ?, 'session.send', 'succeeded', ?, ?)",
                ("job-w", worker_id, json.dumps({"prompt": f"implement {head_sha}"}), json.dumps({"reply_state": "captured"})),
            )
        for idx, (sid, prompt, reply_text, apath) in enumerate(
            ((r1_id, p1, r1_reply, r1_archive), (r2_id, p2, r2_reply, r2_archive)),
            start=1,
        ):
            con.execute(
                "INSERT INTO chatgpt_jobs VALUES (?, ?, 'session.create', 'succeeded', '{}', '{}')",
                (f"job-c{idx}", sid),
            )
            res_obj = {
                "reply_state": "captured",
                "receipt_durable": True,
                "reply_sha256": ev.sha256_text(reply_text),
                "archive_path": str(apath),
            }
            con.execute(
                "INSERT INTO chatgpt_jobs VALUES (?, ?, 'session.send', 'succeeded', ?, ?)",
                (f"job-s{idx}", sid, json.dumps({"prompt": prompt}), json.dumps(res_obj)),
            )
        con.commit()
    finally:
        con.close()
    return p1, p2


class TestCanonicalPublisherE2E(unittest.TestCase):
    def test_cli_dry_run_real_git_and_sqlite_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo_dir = root / "repo"
            repo_dir.mkdir()
            head_sha = _init_git_repo(repo_dir)
            db_path = root / "work-items.sqlite3"
            p1, p2 = _create_so_mcp_db(db_path, head_sha=head_sha, pr_number=75)

            cli = Path(__file__).resolve().parent / "publish_review_evidence.py"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(cli),
                    "--repo", REPO,
                    "--pr", "75",
                    "--repo-dir", str(repo_dir),
                    "--worker-session", WORKER_UUID,
                    "--reviewer-1", REV1_UUID,
                    "--reviewer-2", REV2_UUID,
                    "--session-db", str(db_path),
                    "--dry-run",
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            out = json.loads(proc.stdout)
            self.assertTrue(out["ok"])
            self.assertTrue(out["dry_run"])
            self.assertFalse(out["published"])
            self.assertEqual(out["head_sha"], head_sha)
            payload = out["payload"]
            self.assertEqual(set(payload.keys()), set(ev.CANONICAL_EVIDENCE_FIELDS))
            self.assertEqual(payload["reviewer_1_prompt_sha256"], ev.sha256_text(p1))
            self.assertEqual(payload["reviewer_2_prompt_sha256"], ev.sha256_text(p2))
            self.assertIn("a --> b", payload["reviewer_1_reply"])

            body = out["comment_body"]
            for sid in (WORKER_UUID, REV1_UUID, REV2_UUID):
                self.assertNotIn(f"`{sid}`", body)
                self.assertIn(sid, body)

            # Single-line marker must parse identically under both release_train_evidence & release_train_pr_gate.
            verifier = ev.make_sqlite_session_verifier(db_path, repo=REPO)
            ok, reason = ev.verify_review_evidence(
                [body], head_sha, session_verifier=verifier, pr_number=75, repo=REPO, min_schema_version=2
            )
            self.assertTrue(ok, msg=reason)

            # Legacy or mismatched reply_sha256 fields in comment must not block when prompt_sha256 and raw APPROVE pass.
            legacy_payload = dict(payload)
            legacy_payload["reviewer_1_reply_sha256"] = "0" * 64
            legacy_payload["reviewer_2_reply_sha256"] = "0" * 64
            legacy_body = ev.render_review_evidence_marker(legacy_payload)
            ok_legacy, reason_legacy = ev.verify_review_evidence(
                [legacy_body], head_sha, session_verifier=verifier, pr_number=75, repo=REPO, min_schema_version=2
            )
            self.assertTrue(ok_legacy, msg=reason_legacy)
            gate_payload = pr_gate._extract_evidence([body], head_sha, 75)
            self.assertEqual(gate_payload["head_ref_oid"], head_sha)
            self.assertEqual(gate_payload["reviewer_1_prompt_sha256"], ev.sha256_text(p1))

    def test_supersedes_commits_and_fail_closed_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            head_sha = "a" * 40
            old_sha = "b" * 40
            db_path = root / "work-items.sqlite3"
            _create_so_mcp_db(
                db_path,
                head_sha=head_sha,
                pr_number=88,
                worker_id="gemini-subagent-1",
                supersedes_sha=old_sha,
            )
            posted: list[tuple[str, int, str]] = []
            res = pub.publish_review_evidence(
                db_path=db_path,
                repo=REPO,
                pr_number=88,
                head_sha=head_sha,
                worker_session="gemini-subagent-1",
                reviewer_1=REV1_UUID,
                reviewer_2=REV2_UUID,
                supersedes_commits=[old_sha],
                now_utc="2026-12-20T00:00:00Z",
                dry_run=False,
                post_comment_fn=lambda r, n, b: (posted.append((r, n, b)) or "https://github.com/example/comment/1"),
            )
            self.assertTrue(res["published"])
            self.assertEqual(len(posted), 1)
            self.assertEqual(res["payload"]["supersedes_commits"], [old_sha])

            # Reject backticked session ID and never call post_comment_fn.
            posted.clear()
            with self.assertRaises(pub.PublishEvidenceError):
                pub.publish_review_evidence(
                    db_path=db_path,
                    repo=REPO,
                    pr_number=88,
                    head_sha=head_sha,
                    worker_session="gemini-subagent-1",
                    reviewer_1=f"`{REV1_UUID}`",
                    reviewer_2=REV2_UUID,
                    dry_run=False,
                    post_comment_fn=lambda r, n, b: (posted.append((r, n, b)) or ""),
                )
            self.assertEqual(posted, [])

    def test_publisher_rejects_bad_verdict_and_missing_repo_binding(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            head_sha = "d" * 40
            db_bad_verdict = root / "bad_verdict.sqlite3"
            _create_so_mcp_db(
                db_bad_verdict,
                head_sha=head_sha,
                pr_number=91,
                r2_reply="Found P1 bug.\nFinal Verdict: REQUEST_CHANGES\n",
            )
            with self.assertRaises(pub.PublishEvidenceError) as ctx:
                pub.publish_review_evidence(
                    db_path=db_bad_verdict,
                    repo=REPO,
                    pr_number=91,
                    head_sha=head_sha,
                    worker_session=WORKER_UUID,
                    reviewer_1=REV1_UUID,
                    reviewer_2=REV2_UUID,
                    dry_run=True,
                )
            self.assertIn("strict verdict check failed", str(ctx.exception))

            db_no_repo = root / "no_repo.sqlite3"
            _create_so_mcp_db(
                db_no_repo,
                head_sha=head_sha,
                pr_number=91,
                r1_prompt_override=f"Review PR #91 head {head_sha} without repo name.",
            )
            with self.assertRaises(pub.PublishEvidenceError) as ctx2:
                pub.publish_review_evidence(
                    db_path=db_no_repo,
                    repo=REPO,
                    pr_number=91,
                    head_sha=head_sha,
                    worker_session=WORKER_UUID,
                    reviewer_1=REV1_UUID,
                    reviewer_2=REV2_UUID,
                    dry_run=True,
                )
            self.assertIn("not bound to repository", str(ctx2.exception))


class TestNonRetroactiveSchemaCutoff(unittest.TestCase):
    def _legacy_v1_marker(self, head_sha: str, **extra: object) -> str:
        obj: dict[str, object] = {
            "head_sha": head_sha,
            "worker_session": WORKER_UUID,
            "reviewer_1": REV1_UUID,
            "reviewer_2": REV2_UUID,
            "verdict": "APPROVE_2X",
        }
        obj.update(extra)
        return ev.render_review_evidence_marker(obj)

    def test_cutoff_boundaries_and_no_self_downgrade(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            head_sha = "e" * 40
            db_path = root / "work-items.sqlite3"
            _create_so_mcp_db(db_path, head_sha=head_sha, pr_number=101)
            verifier = ev.make_sqlite_session_verifier(db_path, repo=REPO)
            legacy_comment = self._legacy_v1_marker(head_sha[:12])

            # 1s BEFORE cutoff -> V1 historical commit passes!
            ok_pre, reason_pre = ev.verify_review_evidence(
                [legacy_comment], head_sha, session_verifier=verifier, pr_number=101, repo=REPO,
                commit_timestamp="2026-12-10T05:59:59Z",
            )
            self.assertTrue(ok_pre, msg=reason_pre)

            # AT cutoff -> V2 enforced, legacy 5-field marker rejected!
            ok_at, reason_at = ev.verify_review_evidence(
                [legacy_comment], head_sha, session_verifier=verifier, pr_number=101, repo=REPO,
                commit_timestamp="2026-12-10T06:00:00Z",
            )
            self.assertFalse(ok_at)
            self.assertIn("schema v2", reason_at)

            # Self-downgrade attempt (declaring schema_version=1 post-cutoff) -> Fail-Closed!
            downgrade_comment = self._legacy_v1_marker(head_sha, schema_version=1)
            ok_down, reason_down = ev.verify_review_evidence(
                [downgrade_comment], head_sha, session_verifier=verifier, pr_number=101, repo=REPO,
                commit_timestamp="2026-12-10T06:00:01Z",
            )
            self.assertFalse(ok_down)
            self.assertIn("cannot downgrade past cutoff", reason_down)

            # Pre-cutoff marker claiming schema_version=2 is held to V2 standards!
            v2_claim_incomplete = self._legacy_v1_marker(head_sha, schema_version=2)
            ok_v2c, reason_v2c = ev.verify_review_evidence(
                [v2_claim_incomplete], head_sha, session_verifier=verifier, pr_number=101, repo=REPO,
                commit_timestamp="2026-12-10T05:59:59Z",
            )
            self.assertFalse(ok_v2c)
            self.assertIn("schema v2", reason_v2c)

            # Canonical 11-field comment passes AT and AFTER cutoff!
            _, canonical_comment = pub.build_and_verify_evidence_comment(
                db_path=db_path, repo=REPO, pr_number=101, head_sha=head_sha,
                worker_session=WORKER_UUID, reviewer_1=REV1_UUID, reviewer_2=REV2_UUID,
            )
            ok_canon, reason_canon = ev.verify_review_evidence(
                [canonical_comment], head_sha, session_verifier=verifier, pr_number=101, repo=REPO,
                commit_timestamp="2026-12-10T06:00:00Z",
            )
            self.assertTrue(ok_canon, msg=reason_canon)

    def test_v1_never_relaxes_security_floor_and_invalid_timestamps_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            head_sha = "f" * 40
            db_path = root / "work-items.sqlite3"
            _create_so_mcp_db(
                db_path, head_sha=head_sha, pr_number=102,
                r1_reply="Critical P0 found.\nFinal Verdict: REJECT\n",
            )
            verifier = ev.make_sqlite_session_verifier(db_path, repo=REPO)
            legacy_comment = self._legacy_v1_marker(head_sha)

            # Even pre-cutoff, REJECT verdict MUST fail.
            ok_rej, reason_rej = ev.verify_review_evidence(
                [legacy_comment], head_sha, session_verifier=verifier, pr_number=102, repo=REPO,
                commit_timestamp="2026-12-01T00:00:00Z",
            )
            self.assertFalse(ok_rej)
            self.assertIn("strict verdict check failed", reason_rej)

            # Timezone-naive or malformed commit_timestamp MUST fail closed.
            for bad_ts in ("2026-12-10T05:00:00", "not-a-date", ""):
                ok_ts, reason_ts = ev.verify_review_evidence(
                    [legacy_comment], head_sha, commit_timestamp=bad_ts
                )
                self.assertFalse(ok_ts)
                self.assertIn("invalid commit_timestamp", reason_ts)

            # Invalid env cutoff MUST fail closed.
            with mock.patch.dict(os.environ, {ev.SCHEMA_CUTOFF_ENV_VAR: "bad-cutoff"}):
                ok_env, reason_env = ev.verify_review_evidence(
                    [legacy_comment], head_sha, commit_timestamp="2026-12-10T05:00:00Z"
                )
                self.assertFalse(ok_env)
                self.assertIn("invalid schema cutoff configuration", reason_env)

    def test_integration_and_selection_wiring_with_cutoff(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo_dir = root / "repo"
            repo_dir.mkdir()
            head_sha = _init_git_repo(repo_dir)
            db_path = root / "work-items.sqlite3"
            _create_so_mcp_db(db_path, head_sha=head_sha, pr_number=105)
            verifier = ev.make_sqlite_session_verifier(db_path, repo=REPO)
            legacy_comment = self._legacy_v1_marker(head_sha)
            _, canonical_comment = pub.build_and_verify_evidence_comment(
                db_path=db_path, repo=REPO, pr_number=105, head_sha=head_sha,
                worker_session=WORKER_UUID, reviewer_1=REV1_UUID, reviewer_2=REV2_UUID,
            )

            # verify_rebased_review_evidence: pre-cutoff mergedAt accepts V1, post-cutoff requires V2.
            ok_pre, _, _ = ie.verify_rebased_review_evidence(
                [legacy_comment], head_sha, head_sha,
                review_verifier=ev.verify_review_evidence,
                session_verifier=verifier, pr_number=105, repo=REPO, repo_dir=str(repo_dir),
                commit_timestamp="2026-12-10T05:59:59Z",
            )
            self.assertTrue(ok_pre)

            ok_post_legacy, reason_post, _ = ie.verify_rebased_review_evidence(
                [legacy_comment], head_sha, head_sha,
                review_verifier=ev.verify_review_evidence,
                session_verifier=verifier, pr_number=105, repo=REPO, repo_dir=str(repo_dir),
                commit_timestamp="2026-12-10T06:00:00Z",
            )
            self.assertFalse(ok_post_legacy)
            self.assertIn("schema v2", reason_post)

            ok_post_canon, _, _ = ie.verify_rebased_review_evidence(
                [canonical_comment], head_sha, head_sha,
                review_verifier=ev.verify_review_evidence,
                session_verifier=verifier, pr_number=105, repo=REPO, repo_dir=str(repo_dir),
                commit_timestamp="2026-12-10T06:00:00Z",
            )
            self.assertTrue(ok_post_canon)

            # select_eligible_prs: before cutoff, pre-cutoff PR passes with V1 while post-cutoff PR requires V2.
            all_green = {r: "success" for r in sel.REQUIRED_CHECKS}
            pr_old = sel.CandidatePR(105, "old", head_sha, "2026-12-10T05:59:59Z", False, [], all_green, [legacy_comment], closing_issues=[9105])
            pr_new_bad = sel.CandidatePR(105, "new bad", head_sha, "2026-12-10T06:00:00Z", False, [], all_green, [legacy_comment], closing_issues=[9105])
            pr_new_ok = sel.CandidatePR(105, "new ok", head_sha, "2026-12-10T06:00:00Z", False, [], all_green, [canonical_comment], closing_issues=[9105])

            elig, skip = sel.select_eligible_prs(
                [pr_old, pr_new_bad, pr_new_ok],
                session_verifier=verifier,
                issue_verifier=lambda _n: (True, "ok"),
                now=datetime(2026, 12, 10, 5, 59, 59, tzinfo=timezone.utc),
            )
            self.assertEqual([p.title for p in elig], ["old", "new ok"])
            self.assertEqual(len(skip), 1)
            self.assertIn("schema v2", skip[0][1])

    def test_cross_cutoff_pr_boarding_post_cutoff_requires_v2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            head_sha = "4" * 40
            db_path = root / "work-items.sqlite3"
            _create_so_mcp_db(db_path, head_sha=head_sha, pr_number=115)
            verifier = ev.make_sqlite_session_verifier(db_path, repo=REPO)
            legacy_comment = self._legacy_v1_marker(head_sha)
            _, canonical_comment = pub.build_and_verify_evidence_comment(
                db_path=db_path, repo=REPO, pr_number=115, head_sha=head_sha,
                worker_session=WORKER_UUID, reviewer_1=REV1_UUID, reviewer_2=REV2_UUID,
            )
            all_green = {r: "success" for r in sel.REQUIRED_CHECKS}
            pr_v1 = sel.CandidatePR(115, "pre-cutoff-created v1", head_sha, "2026-12-10T05:00:00Z", False, [], all_green, [legacy_comment], closing_issues=[9115])
            pr_v2 = sel.CandidatePR(115, "pre-cutoff-created v2", head_sha, "2026-12-10T05:00:00Z", False, [], all_green, [canonical_comment], closing_issues=[9115])

            post_cutoff_now = datetime(2026, 12, 10, 6, 0, 0, tzinfo=timezone.utc)
            elig, skip = sel.select_eligible_prs(
                [pr_v1, pr_v2],
                session_verifier=verifier,
                issue_verifier=lambda _n: (True, "ok"),
                now=post_cutoff_now,
            )
            self.assertEqual([p.title for p in elig], ["pre-cutoff-created v2"])
            self.assertEqual(len(skip), 1)
            self.assertIn("schema v2", skip[0][1])

    def test_backticked_session_in_reviewer_reply_allowed_but_summary_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            head_sha = "5" * 40
            db_path = root / "work-items.sqlite3"
            _create_so_mcp_db(
                db_path,
                head_sha=head_sha,
                pr_number=116,
                r1_reply=f"Audited worker `{WORKER_UUID}` thoroughly.\nFinal Verdict: APPROVE\n",
            )
            payload, comment_body = pub.build_and_verify_evidence_comment(
                db_path=db_path,
                repo=REPO,
                pr_number=116,
                head_sha=head_sha,
                worker_session=WORKER_UUID,
                reviewer_1=REV1_UUID,
                reviewer_2=REV2_UUID,
            )
            rendered = pub.render_evidence_comment(payload, repo=REPO, pr_number=116)
            self.assertEqual(rendered, comment_body)
            self.assertIn(f"`{WORKER_UUID}`", rendered.split("<!-- AIMBA_REVIEW_EVIDENCE:", 1)[1])

            bad_summary = rendered.replace(
                f"- Worker session: {WORKER_UUID}",
                f"- Worker session: `{WORKER_UUID}`",
                1,
            )
            with self.assertRaises(pub.PublishEvidenceError):
                pub._assert_no_backticked_session_ids(bad_summary, payload)


    def test_pr_gate_accepts_supersedes_publisher_output_and_rejects_bad_extras(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            head_sha = "1" * 40
            old_sha = "2" * 40
            db_path = root / "work-items.sqlite3"
            _create_so_mcp_db(
                db_path,
                head_sha=head_sha,
                pr_number=110,
                supersedes_sha=old_sha,
            )
            _, comment_body = pub.build_and_verify_evidence_comment(
                db_path=db_path,
                repo=REPO,
                pr_number=110,
                head_sha=head_sha,
                worker_session=WORKER_UUID,
                reviewer_1=REV1_UUID,
                reviewer_2=REV2_UUID,
                supersedes_commits=[old_sha],
                now_utc="2026-12-20T00:00:00Z",
            )
            gate_payload = pr_gate._extract_evidence([comment_body], head_sha, 110)
            self.assertEqual(gate_payload["head_ref_oid"], head_sha)
            self.assertEqual(gate_payload["pr_number"], 110)

    def test_whitespace_timestamps_and_v2_verdict_without_session_verifier(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            head_sha = "3" * 40
            db_path = root / "work-items.sqlite3"
            _create_so_mcp_db(db_path, head_sha=head_sha, pr_number=112)
            verifier = ev.make_sqlite_session_verifier(db_path, repo=REPO)
            _, canonical_comment = pub.build_and_verify_evidence_comment(
                db_path=db_path, repo=REPO, pr_number=112, head_sha=head_sha,
                worker_session=WORKER_UUID, reviewer_1=REV1_UUID, reviewer_2=REV2_UUID,
            )

            # Whitespace-only created_at must NOT downgrade to V1; must fail closed in select_eligible_prs.
            all_green = {r: "success" for r in sel.REQUIRED_CHECKS}
            pr_ws = sel.CandidatePR(112, "ws created_at", head_sha, "   ", False, [], all_green, [canonical_comment], closing_issues=[9112])
            elig, skip = sel.select_eligible_prs(
                [pr_ws],
                session_verifier=verifier,
                issue_verifier=lambda _n: (True, "ok"),
            )
            self.assertEqual(elig, [])
            self.assertEqual(len(skip), 1)
            self.assertIn("invalid commit_timestamp", skip[0][1])

            # V2 inline reply with REQUEST_CHANGES MUST be rejected even when session_verifier is None!
            bad_r1 = "Found P1 issue.\nFinal Verdict: REQUEST_CHANGES\n"
            good_r2 = "Looks good.\nFinal Verdict: APPROVE\n"
            bad_v2_marker = ev.render_review_evidence_marker({
                "head_sha": head_sha,
                "worker_session": WORKER_UUID,
                "reviewer_1": REV1_UUID,
                "reviewer_2": REV2_UUID,
                "verdict": "APPROVE_2X",
                "reviewer_1_prompt_sha256": "a" * 64,
                "reviewer_2_prompt_sha256": "b" * 64,
                "reviewer_1_reply_sha256": ev.sha256_text(bad_r1),
                "reviewer_2_reply_sha256": ev.sha256_text(good_r2),
                "reviewer_1_reply": bad_r1,
                "reviewer_2_reply": good_r2,
            })
            ok_v2_no_sv, reason_v2_no_sv = ev.verify_review_evidence(
                [bad_v2_marker], head_sha, session_verifier=None, commit_timestamp="2026-12-10T06:00:00Z",
            )
            self.assertFalse(ok_v2_no_sv)
            self.assertIn("strict verdict check failed", reason_v2_no_sv)


if __name__ == "__main__":
    unittest.main()

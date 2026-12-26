"""Round 4 regression tests for publish_review_evidence.py CLI (Issue #488 / PR #491)."""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

CI_DIR = Path(__file__).resolve().parent
CLI_SCRIPT = CI_DIR / "publish_review_evidence.py"


def _write_exec(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    os.chmod(path, 0o755)
    return path


def _init_git_repo(repo_dir: Path, commit_msg: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "t@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "t@example.com",
    }
    subprocess.run(["git", "init", "-q"], cwd=repo_dir, check=True, env=env)
    (repo_dir / "README.md").write_text("hello\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=repo_dir, check=True, env=env)
    subprocess.run(["git", "commit", "-q", "-m", commit_msg], cwd=repo_dir, check=True, env=env)
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo_dir, text=True).strip()


def _create_somcp_db(db_path: Path, *, worker_uuid: str | None = None) -> None:
    con = sqlite3.connect(db_path)
    try:
        con.execute(
            "CREATE TABLE IF NOT EXISTS chatgpt_jobs "
            "(conversation_id TEXT, operation TEXT, status TEXT, arguments_json TEXT, result_json TEXT)"
        )
        if worker_uuid:
            con.execute(
                "INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', '{}', '{}')",
                (worker_uuid,),
            )
        con.commit()
    finally:
        con.close()


def _make_fake_env(root: Path, *, db_path: Path, sha: str, pr_body_text: str) -> tuple[dict[str, str], Path, Path]:
    key_file = root / "hmac.key"
    key_file.write_text("r4-test-hmac-key-0123456789abcdef\n", encoding="utf-8")
    os.chmod(key_file, 0o600)
    state_file = root / "gh_state.json"
    state_file.write_text(
        json.dumps({"title": "feat: r4 test", "body": pr_body_text, "headRefOid": sha, "comments": [], "labels": []}),
        encoding="utf-8",
    )
    record_log = root / "record_calls.jsonl"
    fake_bin = root / "bin"
    fake_bin.mkdir(exist_ok=True)
    _write_exec(
        fake_bin / "gh",
        f"""#!{sys.executable}
import json, sys
from pathlib import Path
st_p = Path({str(state_file)!r})
st = json.loads(st_p.read_text(encoding="utf-8"))
if sys.argv[1:3] == ["pr", "view"]:
    print(json.dumps(st))
elif sys.argv[1:3] == ["pr", "comment"]:
    url = f"https://github.com/oahcom/AiMemoryBrainArchitecture/pull/4860#issuecomment-{{len(st['comments']) + 1}}"
    st["comments"].append({{"url": url, "body": sys.stdin.read()}})
    st_p.write_text(json.dumps(st), encoding="utf-8")
    print(url)
else:
    sys.exit(2)
""",
    )
    fake_rcpt = _write_exec(
        fake_bin / "svc-gemini-receipts",
        f"""#!{sys.executable}
import json, sys, tempfile
from pathlib import Path
sys.path.insert(0, {str(CI_DIR)!r})
import release_train_receipt_ledger as gr
sub, req = sys.argv[1], json.loads(sys.stdin.read())
with Path({str(record_log)!r}).open("a", encoding="utf-8") as fh:
    fh.write(json.dumps({{"subcommand": sub, "review_id": req.get("review_id")}}) + "\\n")
with tempfile.TemporaryDirectory() as td:
    if sub == "record-pr-review":
        pf, rf = Path(td) / "p.txt", Path(td) / "r.txt"
        pf.write_text(req["prompt"], encoding="utf-8")
        rf.write_text(req["reply"], encoding="utf-8")
        rc = gr.main([
            "record-pr-review", "--session-db", {str(db_path)!r},
            "--review-id", req["review_id"], "--repo", req["repo"],
            "--pr", str(req["pr_number"]), "--head-sha", req["head_sha"],
            "--reviewer-slot", req["reviewer_slot"],
            "--prompt-file", str(pf), "--reply-file", str(rf),
        ])
        if rc != 0:
            sys.exit(rc)
    elif sub == "verify":
        rec, reason = gr.verify_gemini_pr_review_receipt(
            db_path=Path({str(db_path)!r}), role=req["reviewer_slot"], sid=req["review_id"],
            head_sha=req["head_sha"], pr_number=int(req["pr_number"]), repo=req["repo"],
            expected_prompt_sha256=req["expected_prompt_sha256"],
            expected_reply_sha256=req.get("expected_reply_sha256", ""), inline_reply=req["inline_reply"],
        )
        if rec is None:
            print(json.dumps({{"ok": False, "error": reason}}), file=sys.stderr)
            sys.exit(1)
        print(json.dumps({{"ok": True, "verified": req["review_id"]}}))
    else:
        sys.exit(2)
""",
    )
    env = {
        "AIMBA_GEMINI_RECEIPT_HMAC_KEY_FILE": str(key_file),
        "PATH": f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '')}",
        "AIMBA_EVIDENCE_CLI_RECEIPT_CMD": str(fake_rcpt),
        "AIMBA_EVIDENCE_CLI_USE_SUDO": "0",
        "AIMBA_EVIDENCE_CLI_GH_MAX_RETRIES": "1",
    }
    return env, record_log, state_file


def _record_call_count(record_log: Path) -> int:
    if not record_log.exists():
        return 0
    return sum(
        1 for line in record_log.read_text(encoding="utf-8").splitlines()
        if line.strip() and json.loads(line).get("subcommand") == "record-pr-review"
    )


class TestPublishReviewEvidenceCliRound4(unittest.TestCase):
    def _run_cli(self, args: list[str], *, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        for k in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy", "ALL_PROXY", "all_proxy"):
            env.pop(k, None)
        if env_extra:
            env.update(env_extra)
        return subprocess.run(
            [sys.executable, str(CLI_SCRIPT), *args],
            capture_output=True, text=True, env=env, timeout=30,
        )

    def test_p1_chatgpt_uuid_worker_with_dual_gemini_positive_and_fail_closed_no_write(self) -> None:
        worker_uuid = "11111111-2222-3333-4444-555555555555"
        with tempfile.TemporaryDirectory(prefix="art_r4_uuid_") as td:
            root = Path(td)
            repo_dir = root / "repo"
            repo_dir.mkdir()
            sha = _init_git_repo(repo_dir, "feat: chatgpt uuid worker with gemini dual review")
            pr_body = root / "pr_body.md"
            pr_body_text = "Summary of PR #4860.\n"
            pr_body.write_text(pr_body_text, encoding="utf-8")
            p1, r1, p2, r2 = root / "p1.txt", root / "r1.txt", root / "p2.txt", root / "r2.txt"
            p1.write_text(f"Review oahcom/AiMemoryBrainArchitecture PR #4860 head {sha} slot 1.\n", encoding="utf-8")
            r1.write_text("Approved by R1.\nFINAL_VERDICT: APPROVE\n", encoding="utf-8")
            p2.write_text(f"Review oahcom/AiMemoryBrainArchitecture PR #4860 head {sha} slot 2.\n", encoding="utf-8")
            r2.write_text("Approved by R2.\nFINAL_VERDICT: APPROVE\n", encoding="utf-8")

            # (a) SQLite missing/unreadable -> fail-closed & 0 record-pr-review calls
            missing_db = root / "missing.sqlite3"
            (root / "m").mkdir(exist_ok=True)
            env_miss, log_miss, _ = _make_fake_env(root / "m", db_path=missing_db, sha=sha, pr_body_text=pr_body_text)
            base_args = [
                "submit", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4860",
                "--repo-dir", str(repo_dir), "--pr-body-file", str(pr_body),
                "--worker-session", worker_uuid,
                "--reviewer-1", "gemini-r1-uuid", "--reviewer-2", "gemini-r2-uuid",
                "--reviewer-1-account", "acct-a", "--reviewer-2-account", "acct-b",
                "--review-provider", "gemini",
                "--reviewer-1-prompt-file", str(p1), "--reviewer-1-reply-file", str(r1),
                "--reviewer-2-prompt-file", str(p2), "--reviewer-2-reply-file", str(r2),
                "--apply", "--json",
            ]
            res_miss = self._run_cli([*base_args, "--session-db", str(missing_db)], env_extra=env_miss)
            self.assertNotEqual(res_miss.returncode, 0)
            self.assertIn("not readable", res_miss.stderr)
            self.assertEqual(_record_call_count(log_miss), 0)

            # (b) SQLite readable but missing worker UUID record -> fail-closed & 0 record-pr-review calls
            empty_dir = root / "empty"
            empty_dir.mkdir()
            empty_db = empty_dir / "work-items.sqlite3"
            _create_somcp_db(empty_db, worker_uuid=None)
            env_empty, log_empty, _ = _make_fake_env(empty_dir, db_path=empty_db, sha=sha, pr_body_text=pr_body_text)
            res_empty = self._run_cli([*base_args, "--session-db", str(empty_db)], env_extra=env_empty)
            self.assertNotEqual(res_empty.returncode, 0)
            self.assertIn("has no succeeded execution record in so-mcp", res_empty.stderr)
            self.assertEqual(_record_call_count(log_empty), 0)

            # (c) SQLite has valid succeeded worker UUID record -> passes & publishes
            ok_dir = root / "ok"
            ok_dir.mkdir()
            ok_db = ok_dir / "work-items.sqlite3"
            _create_somcp_db(ok_db, worker_uuid=worker_uuid)
            env_ok, log_ok, state_ok = _make_fake_env(ok_dir, db_path=ok_db, sha=sha, pr_body_text=pr_body_text)
            res_ok = self._run_cli([*base_args, "--session-db", str(ok_db)], env_extra=env_ok)
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr + res_ok.stdout)
            out_ok = json.loads(res_ok.stdout)
            self.assertTrue(out_ok["ok"])
            self.assertEqual(out_ok["payload"]["worker_session"], worker_uuid)
            self.assertEqual(_record_call_count(log_ok), 2)
            self.assertEqual(len(json.loads(state_ok.read_text(encoding="utf-8"))["comments"]), 1)

    def test_p1_readonly_checks_precede_gemini_receipt_writes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art_r4_order_") as td:
            root = Path(td)
            repo_dir = root / "repo"
            repo_dir.mkdir()
            sha = _init_git_repo(repo_dir, "feat: pre-write checks")
            pr_body = root / "pr_body.md"
            pr_body_text = "Summary of PR #4860.\n"
            pr_body.write_text(pr_body_text, encoding="utf-8")
            p1, r1, p2, r2 = root / "p1.txt", root / "r1.txt", root / "p2.txt", root / "r2.txt"
            p1.write_text(f"Review oahcom/AiMemoryBrainArchitecture PR #4860 head {sha} slot 1.\n", encoding="utf-8")
            r1.write_text("A" * 5000 + "\nFINAL_VERDICT: APPROVE\n", encoding="utf-8")
            p2.write_text(f"Review oahcom/AiMemoryBrainArchitecture PR #4860 head {sha} slot 2.\n", encoding="utf-8")
            r2.write_text("Approved by R2.\nFINAL_VERDICT: APPROVE\n", encoding="utf-8")

            # (a) max_comment_bytes exceeded -> fails before record-pr-review (0 calls)
            d1 = root / "maxbytes"
            d1.mkdir()
            db1 = d1 / "work-items.sqlite3"
            _create_somcp_db(db1)
            env1, log1, _ = _make_fake_env(d1, db_path=db1, sha=sha, pr_body_text=pr_body_text)
            env1["AIMBA_EVIDENCE_CLI_MAX_COMMENT_BYTES"] = "4096"
            res_mb = self._run_cli([
                "submit", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4860",
                "--repo-dir", str(repo_dir), "--pr-body-file", str(pr_body),
                "--worker-session", "gemini-flash-r4",
                "--reviewer-1", "gemini-r1-mb", "--reviewer-2", "gemini-r2-mb",
                "--reviewer-1-account", "acct-a", "--reviewer-2-account", "acct-b",
                "--review-provider", "gemini",
                "--reviewer-1-prompt-file", str(p1), "--reviewer-1-reply-file", str(r1),
                "--reviewer-2-prompt-file", str(p2), "--reviewer-2-reply-file", str(r2),
                "--session-db", str(db1), "--apply", "--json",
            ], env_extra=env1)
            self.assertNotEqual(res_mb.returncode, 0)
            self.assertIn("exceeds max_comment_bytes", res_mb.stderr)
            self.assertEqual(_record_call_count(log1), 0)

            # (b) target boarding preflight rejects payload -> fails before record-pr-review (0 calls)
            r1.write_text("Approved by R1.\nFINAL_VERDICT: APPROVE\n", encoding="utf-8")
            ci_dir = repo_dir / "scripts" / "ci"
            ci_dir.mkdir(parents=True, exist_ok=True)
            (ci_dir / "check_release_boarding_preflight.py").write_text(
                "def validate_evidence_payload(raw):\n    return None, 'synthetic boarding rejection'\n",
                encoding="utf-8",
            )
            d2 = root / "boarding"
            d2.mkdir()
            db2 = d2 / "work-items.sqlite3"
            _create_somcp_db(db2)
            env2, log2, _ = _make_fake_env(d2, db_path=db2, sha=sha, pr_body_text=pr_body_text)
            res_bp = self._run_cli([
                "submit", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4860",
                "--repo-dir", str(repo_dir), "--pr-body-file", str(pr_body),
                "--worker-session", "gemini-flash-r4",
                "--reviewer-1", "gemini-r1-bp", "--reviewer-2", "gemini-r2-bp",
                "--reviewer-1-account", "acct-a", "--reviewer-2-account", "acct-b",
                "--review-provider", "gemini",
                "--reviewer-1-prompt-file", str(p1), "--reviewer-1-reply-file", str(r1),
                "--reviewer-2-prompt-file", str(p2), "--reviewer-2-reply-file", str(r2),
                "--session-db", str(db2), "--apply", "--json",
            ], env_extra=env2)
            self.assertNotEqual(res_bp.returncode, 0)
            self.assertIn("synthetic boarding rejection", res_bp.stderr)
            self.assertEqual(_record_call_count(log2), 0)

    def test_p2_env_relax_json_error_integration_sha_protocol_and_malformed_attests(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art_r4_p2_") as td:
            root = Path(td)
            repo_dir = root / "repo"
            repo_dir.mkdir()
            sha = _init_git_repo(repo_dir, "feat: p2 checks")
            int_sha = "d" * 40
            pr_body = root / "pr_body.md"
            pr_body_text = "Summary of PR #4860.\n"
            pr_body.write_text(pr_body_text, encoding="utf-8")

            # P2-1: Invalid AIMBA_VERDICT_RELAX_HYPHEN_TECH_TERMS -> structured JSON error (no traceback)
            for bad_val in ("invalid", "2", "01"):
                res_env = self._run_cli([
                    "prompt-check", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4860",
                    "--repo-dir", str(repo_dir), "--pr-body-file", str(pr_body), "--json",
                ], env_extra={"AIMBA_VERDICT_RELAX_HYPHEN_TECH_TERMS": bad_val})
                self.assertEqual(res_env.returncode, 1)
                self.assertNotIn("Traceback", res_env.stderr)
                parsed = json.loads(res_env.stderr)
                self.assertFalse(parsed["ok"])
                self.assertEqual(parsed["error_kind"], "evidence_validation_error")
                self.assertIn("AIMBA_VERDICT_RELAX_HYPHEN_TECH_TERMS", parsed["error"])

            # P2-2: Gemini + --integration-commit-sha + --apply with prompt missing head_sha -> local fail-closed, 0 receipt writes
            p1, r1, p2, r2 = root / "p1.txt", root / "r1.txt", root / "p2.txt", root / "r2.txt"
            p1.write_text(f"Review oahcom/AiMemoryBrainArchitecture PR #4860 integration {int_sha} slot 1.\n", encoding="utf-8")
            r1.write_text("Approved 1.\nFINAL_VERDICT: APPROVE\n", encoding="utf-8")
            p2.write_text(f"Review oahcom/AiMemoryBrainArchitecture PR #4860 integration {int_sha} slot 2.\n", encoding="utf-8")
            r2.write_text("Approved 2.\nFINAL_VERDICT: APPROVE\n", encoding="utf-8")
            d_int = root / "int_proto"
            d_int.mkdir()
            db_int = d_int / "work-items.sqlite3"
            _create_somcp_db(db_int)
            env_int, log_int, _ = _make_fake_env(d_int, db_path=db_int, sha=sha, pr_body_text=pr_body_text)
            res_int = self._run_cli([
                "submit", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4860",
                "--repo-dir", str(repo_dir), "--pr-body-file", str(pr_body),
                "--integration-commit-sha", int_sha,
                "--worker-session", "gemini-flash-r4",
                "--reviewer-1", "gemini-r1-int", "--reviewer-2", "gemini-r2-int",
                "--reviewer-1-account", "acct-a", "--reviewer-2-account", "acct-b",
                "--review-provider", "gemini",
                "--reviewer-1-prompt-file", str(p1), "--reviewer-1-reply-file", str(r1),
                "--reviewer-2-prompt-file", str(p2), "--reviewer-2-reply-file", str(r2),
                "--session-db", str(db_int), "--apply", "--json",
            ], env_extra=env_int)
            self.assertEqual(res_int.returncode, 1)
            self.assertIn("svc-gemini-receipts requires head_sha", res_int.stderr)
            self.assertEqual(_record_call_count(log_int), 0)

            # P2-3: Malformed Aimba-Attests-Commit in pr_body -> fail-closed
            bad_att_body = root / "bad_att.md"
            bad_att_body.write_text("Summary\n\nAimba-Attests-Commit: not-a-40-char-sha\n", encoding="utf-8")
            res_att = self._run_cli([
                "prompt-check", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4860",
                "--repo-dir", str(repo_dir), "--pr-body-file", str(bad_att_body), "--json",
            ])
            self.assertNotEqual(res_att.returncode, 0)
            out_att = json.loads(res_att.stdout)
            self.assertFalse(out_att["ok"])
            self.assertTrue(any("malformed Aimba-Attests-Commit" in e for e in out_att["errors"]))

            good_att_body = root / "good_att.md"
            good_att_body.write_text(f"Summary\n\nAimba-Attests-Commit: {int_sha}\n", encoding="utf-8")
            res_att_ok = self._run_cli([
                "prompt-check", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4860",
                "--repo-dir", str(repo_dir), "--pr-body-file", str(good_att_body), "--json",
            ])
            self.assertEqual(res_att_ok.returncode, 0, res_att_ok.stderr + res_att_ok.stdout)
            self.assertEqual(json.loads(res_att_ok.stdout)["attests_commits"], [int_sha])


if __name__ == "__main__":
    unittest.main()

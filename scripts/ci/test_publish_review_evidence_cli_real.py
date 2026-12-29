#!/usr/bin/env python3
"""Real git repo and real subprocess tests for `publish_review_evidence.py prompt-check|submit` (#488)."""
from __future__ import annotations

import json
import os
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CI_DIR = Path(__file__).resolve().parent
CLI_PATH = CI_DIR / "publish_review_evidence.py"
if str(CI_DIR) not in sys.path:
    sys.path.insert(0, str(CI_DIR))

from release_train_evidence import verify_review_evidence  # noqa: E402


def _init_git_repo(repo_dir: Path, commit_msg: str) -> str:
    subprocess.run(["git", "init", "-q"], cwd=str(repo_dir), check=True)
    subprocess.run(["git", "config", "user.name", "Test User"], cwd=str(repo_dir), check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(repo_dir), check=True)
    (repo_dir / "file.txt").write_text("hello\n", encoding="utf-8")
    subprocess.run(["git", "add", "file.txt"], cwd=str(repo_dir), check=True)
    subprocess.run(["git", "commit", "-q", "-m", commit_msg], cwd=str(repo_dir), check=True)
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=str(repo_dir), text=True).strip()


def _write_exec(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def _create_hmac_key_and_db(root: Path) -> tuple[Path, Path]:
    key_file = root / "hmac.key"
    key_file.write_text("test-secret-hmac-key-for-issue-488-real-cli-tests\n", encoding="utf-8")
    key_file.chmod(0o600)
    db_path = root / "work-items.sqlite3"
    con = sqlite3.connect(str(db_path))
    try:
        con.execute(
            "CREATE TABLE IF NOT EXISTS chatgpt_jobs (conversation_id TEXT, operation TEXT, status TEXT, arguments_json TEXT, result_json TEXT)"
        )
        con.commit()
    finally:
        con.close()
    return key_file, db_path


class PublishReviewEvidenceCliRealTests(unittest.TestCase):
    def _run_cli(self, args: list[str], *, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        for k in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"):
            env.pop(k, None)
        env["PYTHONPATH"] = f"{REPO_ROOT}{os.pathsep}{CI_DIR}"
        env["AIMBA_EVIDENCE_CLI_USE_SUDO"] = "0"
        if env_extra:
            env.update(env_extra)
        return subprocess.run(
            [sys.executable, str(CLI_PATH), *args],
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
            check=False,
        )

    def test_prompt_check_real_git_combine_trailers_braces_and_workers(self) -> None:
        comb_a = "a" * 40
        comb_b = "b" * 40
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo_ok = root / "repo_ok"
            repo_ok.mkdir()
            sha = _init_git_repo(
                repo_ok,
                f"fix(ci): combine replay (#4858)\n\nAimba-Combine-With-Commit: {comb_a}\nAimba-Combine-With-Commit: {comb_b}\n",
            )
            pr_body = root / "pr_body.md"
            pr_body.write_text(
                f"Summary for docs/en/foo.md and docs/zh-CN/foo.md\n\n"
                f"Aimba-Combine-With-Commit: {comb_a}\n"
                f"Aimba-Combine-With-Commit: {comb_b}\n",
                encoding="utf-8",
            )
            prompt = root / "prompt.txt"
            prompt.write_text(
                f"Please review PR #4858 in oahcom/AiMemoryBrainArchitecture at head {sha}.\n"
                f"Verify Aimba-Combine-With-Commit {comb_a} and {comb_b}.\n",
                encoding="utf-8",
            )
            # 1. Valid pass + canonical worker
            res = self._run_cli([
                "prompt-check", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4858",
                "--repo-dir", str(repo_ok), "--pr-body-file", str(pr_body), "--prompt-file", str(prompt),
                "--worker-session", "gemini-flash-abc123", "--reviewer-1", "gemini-rev1-abc123",
                "--reviewer-2", "gemini-rev2-abc123", "--review-provider", "gemini", "--json",
            ])
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            data = json.loads(res.stdout)
            self.assertTrue(data["ok"])
            self.assertEqual(data["combine_with_commits"], [comb_a, comb_b])

            # 2. Brace expansion path blocked
            pr_brace = root / "pr_brace.md"
            pr_brace.write_text(
                f"Updated docs/{{en,zh-CN}}/foo.md\n\nAimba-Combine-With-Commit: {comb_a}\nAimba-Combine-With-Commit: {comb_b}\n",
                encoding="utf-8",
            )
            res_brace = self._run_cli([
                "prompt-check", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4858",
                "--repo-dir", str(repo_ok), "--pr-body-file", str(pr_brace), "--prompt-file", str(prompt), "--json",
            ])
            self.assertNotEqual(res_brace.returncode, 0)
            self.assertIn("CLAIM_BRACE_EXPANSION_UNSUPPORTED", res_brace.stdout)

            # 3. Unclosed HTML comment blocked
            pr_unclosed = root / "pr_unclosed.md"
            pr_unclosed.write_text(
                f"<!-- unclosed\nAimba-Combine-With-Commit: {comb_a}\nAimba-Combine-With-Commit: {comb_b}\n",
                encoding="utf-8",
            )
            res_unclosed = self._run_cli([
                "prompt-check", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4858",
                "--repo-dir", str(repo_ok), "--pr-body-file", str(pr_unclosed), "--prompt-file", str(prompt), "--json",
            ])
            self.assertNotEqual(res_unclosed.returncode, 0)
            self.assertIn("unclosed HTML comment", res_unclosed.stdout)

            # 4. Trailer in commit subject rejected
            repo_subj = root / "repo_subj"
            repo_subj.mkdir()
            sha_subj = _init_git_repo(repo_subj, f"fix: Aimba-Combine-With-Commit: {comb_a}")
            pr_one = root / "pr_one.md"
            pr_one.write_text(f"Aimba-Combine-With-Commit: {comb_a}\n", encoding="utf-8")
            prompt_subj = root / "prompt_subj.txt"
            prompt_subj.write_text(f"Review PR #4858 in oahcom/AiMemoryBrainArchitecture head {sha_subj} combine {comb_a}", encoding="utf-8")
            res_subj = self._run_cli([
                "prompt-check", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4858",
                "--repo-dir", str(repo_subj), "--pr-body-file", str(pr_one), "--prompt-file", str(prompt_subj), "--json",
            ])
            self.assertNotEqual(res_subj.returncode, 0)
            self.assertIn("commit subject must not contain", res_subj.stdout)

            # 5. Mismatched commit %B vs PR body rejected
            pr_mismatch = root / "pr_mismatch.md"
            pr_mismatch.write_text(f"Aimba-Combine-With-Commit: {comb_a}\n", encoding="utf-8")
            res_mm = self._run_cli([
                "prompt-check", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4858",
                "--repo-dir", str(repo_ok), "--pr-body-file", str(pr_mismatch), "--prompt-file", str(prompt), "--json",
            ])
            self.assertNotEqual(res_mm.returncode, 0)
            self.assertIn("mismatch with PR body", res_mm.stdout)

            # 6. Exceeding MAX_COMBINE_UNIT_COMMITS - 1 (6 SHAs) rejected
            six_shas = [f"{i}" * 40 for i in range(1, 7)]
            pr_six = root / "pr_six.md"
            pr_six.write_text("\n".join(f"Aimba-Combine-With-Commit: {s}" for s in six_shas) + "\n", encoding="utf-8")
            res_six = self._run_cli([
                "prompt-check", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4858",
                "--head-sha", sha, "--repo-dir", str(root), "--pr-body-file", str(pr_six), "--json",
            ])
            self.assertNotEqual(res_six.returncode, 0)
            self.assertIn("exceeds limit", res_six.stdout)

            # 7. Worker session matrix
            for bad_worker in (
                "00000000-0000-0000-0000-000000000000",  # nil UUID rejected even for ChatGPT worker
                "flash-worker-1",
                "gemini:colon-1",
                "independent-coldstart-1",
                "gemini-placeholder",
            ):
                r_bad = self._run_cli([
                    "prompt-check", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4858",
                    "--repo-dir", str(repo_ok), "--pr-body-file", str(pr_body), "--prompt-file", str(prompt),
                    "--worker-session", bad_worker, "--review-provider", "gemini", "--json",
                ])
                self.assertNotEqual(r_bad.returncode, 0, f"Expected reject for worker {bad_worker!r}")

            for good_worker in ("11111111-2222-3333-4444-555555555555", "gemini-flash-abc123", "opencode-run-abc123"):
                r_good = self._run_cli([
                    "prompt-check", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4858",
                    "--repo-dir", str(repo_ok), "--pr-body-file", str(pr_body), "--prompt-file", str(prompt),
                    "--worker-session", good_worker, "--review-provider", "gemini", "--json",
                ])
                self.assertEqual(r_good.returncode, 0, f"Expected pass for worker {good_worker!r}: {r_good.stdout}")

    def test_submit_dry_run_html_escape_and_apply_idempotent_label_resume(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo_dir = root / "repo"
            repo_dir.mkdir()
            sha = _init_git_repo(repo_dir, "docs(attestation): real test (#4860)\n")
            pr_body = root / "pr_body.md"
            pr_body.write_text("Clean PR body for docs/en/a.md\n", encoding="utf-8")
            p1 = root / "p1.txt"
            p2 = root / "p2.txt"
            r1 = root / "r1.txt"
            r2 = root / "r2.txt"
            p1.write_text(f"Independent review 1 of PR #4860 in oahcom/AiMemoryBrainArchitecture at {sha}.", encoding="utf-8")
            p2.write_text(f"Independent review 2 of PR #4860 in oahcom/AiMemoryBrainArchitecture at {sha}.", encoding="utf-8")
            # Include raw --> HTML comment AND "Owner-Reject Isolation" in reply!
            r1.write_text(
                'Checked <!-- aimba-retroactive-attestation: {"version":1} --> and Owner-Reject Isolation.\nFINAL_VERDICT: APPROVE\n',
                encoding="utf-8",
            )
            r2.write_text(
                "All 6 dimensions verified cleanly with zero conflicts.\nFINAL_VERDICT: APPROVE\n",
                encoding="utf-8",
            )
            key_file, db_path = _create_hmac_key_and_db(root)
            hmac_env = {"AIMBA_GEMINI_RECEIPT_HMAC_KEY_FILE": str(key_file)}

            # 1. Default dry-run: zero GitHub/SQLite side effects, escapes -->, passes verify_review_evidence
            res_dry = self._run_cli([
                "submit", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4860",
                "--repo-dir", str(repo_dir), "--pr-body-file", str(pr_body),
                "--worker-session", "gemini-flash-abc123",
                "--reviewer-1", "gemini-r1-abc123", "--reviewer-2", "gemini-r2-abc123",
                "--reviewer-1-account", "acct-alpha", "--reviewer-2-account", "acct-beta",
                "--review-provider", "gemini",
                "--reviewer-1-prompt-file", str(p1), "--reviewer-1-reply-file", str(r1),
                "--reviewer-2-prompt-file", str(p2), "--reviewer-2-reply-file", str(r2),
                "--session-db", str(db_path), "--json",
            ], env_extra=hmac_env)
            self.assertEqual(res_dry.returncode, 0, res_dry.stderr + res_dry.stdout)
            dry_data = json.loads(res_dry.stdout)
            self.assertTrue(dry_data["dry_run"])
            self.assertFalse(dry_data["published"])
            self.assertEqual(dry_data["receipt_state"], "dry_run_skipped_record")
            self.assertEqual(dry_data["payload"]["schema_version"], 2)
            self.assertEqual(dry_data["payload"]["reviewer_1_account"], "acct-alpha")
            self.assertEqual(dry_data["payload"]["reviewer_2_account"], "acct-beta")
            self.assertIn("--\\u003e", dry_data["comment_body"])
            ok_v, reason_v = verify_review_evidence(
                [dry_data["comment_body"]], sha, pr_number=4860, repo="oahcom/AiMemoryBrainArchitecture", min_schema_version=2,
            )
            self.assertTrue(ok_v, reason_v)

            # 2. Duplicate accounts rejected
            res_dup_acc = self._run_cli([
                "submit", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4860",
                "--repo-dir", str(repo_dir), "--pr-body-file", str(pr_body),
                "--worker-session", "gemini-flash-abc123",
                "--reviewer-1", "gemini-r1-abc123", "--reviewer-2", "gemini-r2-abc123",
                "--reviewer-1-account", "Acct-Alpha", "--reviewer-2-account", "acct-alpha",
                "--review-provider", "gemini",
                "--reviewer-1-prompt-file", str(p1), "--reviewer-1-reply-file", str(r1),
                "--reviewer-2-prompt-file", str(p2), "--reviewer-2-reply-file", str(r2),
                "--session-db", str(db_path), "--json",
            ])
            self.assertNotEqual(res_dup_acc.returncode, 0)
            self.assertIn("distinct", res_dup_acc.stderr)

            # 3. Invalid env bounds fail-closed
            res_env = self._run_cli(
                ["prompt-check", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4860", "--repo-dir", str(repo_dir), "--pr-body-file", str(pr_body), "--json"],
                env_extra={"AIMBA_EVIDENCE_CLI_SUBPROCESS_TIMEOUT_S": "999"},
            )
            self.assertNotEqual(res_env.returncode, 0)
            self.assertIn("invalid evidence CLI env config", res_env.stderr)

            # 4. --apply --add-ready-label with half-success label failure, then idempotent resume
            state_file = root / "gh_state.json"
            state_file.write_text(json.dumps({"comments": [], "labels": [], "fail_label_once": True}), encoding="utf-8")
            fake_bin = root / "bin"
            fake_bin.mkdir()
            fake_gh = _write_exec(
                fake_bin / "gh",
                f"""#!{sys.executable}
import json, sys
from pathlib import Path
state_p = Path({str(state_file)!r})
st = json.loads(state_p.read_text(encoding="utf-8"))
args = sys.argv[1:]
if args[:2] == ["pr", "view"]:
    print(json.dumps({{"body": "Clean PR body for docs/en/a.md\\n", "headRefOid": {sha!r}, "comments": st["comments"], "labels": st["labels"]}}))
elif args[:1] == ["api"] and any("/comments" in a for a in args):
    cs = st["comments"]
    pages = [cs[i:i + 100] for i in range(0, len(cs), 100)] or [[]]
    print(json.dumps(pages))
elif args[:2] == ["pr", "comment"]:
    body = sys.stdin.read()
    url = f"https://github.com/oahcom/AiMemoryBrainArchitecture/pull/4860#issuecomment-{{len(st['comments']) + 1}}"
    st["comments"].append({{"body": body, "url": url}})
    state_p.write_text(json.dumps(st), encoding="utf-8")
    print(url)
elif args[:2] == ["pr", "edit"]:
    if st.get("fail_label_once"):
        st["fail_label_once"] = False
        state_p.write_text(json.dumps(st), encoding="utf-8")
        print("HTTP 422 simulated label failure", file=sys.stderr)
        sys.exit(1)
    st["labels"].append({{"name": "ready-for-release"}})
    state_p.write_text(json.dumps(st), encoding="utf-8")
    print("labeled")
else:
    sys.exit(2)
""",
            )
            # Fake svc-gemini-receipts that records real HMAC-signed receipts into temp sqlite DB
            fake_rcpt = _write_exec(
                fake_bin / "svc-gemini-receipts",
                f"""#!{sys.executable}
import json, sys, tempfile
from pathlib import Path
sys.path.insert(0, {str(CI_DIR)!r})
import release_train_receipt_ledger as gr
sub = sys.argv[1]
req = json.loads(sys.stdin.read())
with tempfile.TemporaryDirectory() as td:
    if sub == "record-pr-review":
        pf = Path(td) / "p.txt"; rf = Path(td) / "r.txt"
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
            db_path=Path({str(db_path)!r}),
            role=req["reviewer_slot"],
            sid=req["review_id"],
            head_sha=req["head_sha"],
            pr_number=int(req["pr_number"]),
            repo=req["repo"],
            expected_prompt_sha256=req["expected_prompt_sha256"],
            expected_reply_sha256=req.get("expected_reply_sha256", ""),
            inline_reply=req["inline_reply"],
        )
        if rec is None:
            print(json.dumps({{"ok": False, "error": reason}}), file=sys.stderr)
            sys.exit(1)
        print(json.dumps({{"ok": True, "verified": req["review_id"], "prompt_sha256": rec["prompt_sha256"], "reply_sha256": rec["reply_sha256"]}}))
    else:
        sys.exit(2)
""",
            )
            apply_env = {
                **hmac_env,
                "PATH": f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '')}",
                "AIMBA_EVIDENCE_CLI_RECEIPT_CMD": str(fake_rcpt),
                "AIMBA_EVIDENCE_CLI_USE_SUDO": "0",
                "AIMBA_EVIDENCE_CLI_GH_MAX_RETRIES": "1",
            }
            base_apply_args = [
                "submit", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4860",
                "--repo-dir", str(repo_dir), "--pr-body-file", str(pr_body),
                "--worker-session", "gemini-flash-abc123",
                "--reviewer-1", "gemini-r1-abc123", "--reviewer-2", "gemini-r2-abc123",
                "--reviewer-1-account", "acct-alpha", "--reviewer-2-account", "acct-beta",
                "--review-provider", "gemini",
                "--reviewer-1-prompt-file", str(p1), "--reviewer-1-reply-file", str(r1),
                "--reviewer-2-prompt-file", str(p2), "--reviewer-2-reply-file", str(r2),
                "--session-db", str(db_path), "--apply", "--add-ready-label", "--json",
            ]
            # First apply: comment succeeds, label fails once (half-success)
            res_half = self._run_cli(base_apply_args, env_extra=apply_env)
            self.assertNotEqual(res_half.returncode, 0)
            self.assertIn("issuecomment-1", res_half.stderr)
            self.assertIn("failed to add ready-for-release label", res_half.stderr)
            st_mid = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertEqual(len(st_mid["comments"]), 1)
            self.assertEqual(len(st_mid["labels"]), 0)

            # Second apply (--skip-record-receipt): idempotently skips duplicate comment, adds label!
            res_resume = self._run_cli([*base_apply_args, "--skip-record-receipt"], env_extra=apply_env)
            self.assertEqual(res_resume.returncode, 0, res_resume.stderr + res_resume.stdout)
            resume_data = json.loads(res_resume.stdout)
            self.assertTrue(resume_data["ok"])
            self.assertTrue(resume_data["comment_skipped_idempotent"])
            self.assertTrue(resume_data["label_added"])
            st_after = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertEqual(len(st_after["comments"]), 1)
            self.assertEqual(len(st_after["labels"]), 1)

            # Third apply with --force-repost posts a second comment
            res_force = self._run_cli([*base_apply_args, "--skip-record-receipt", "--force-repost"], env_extra=apply_env)
            self.assertEqual(res_force.returncode, 0, res_force.stderr + res_force.stdout)
            force_data = json.loads(res_force.stdout)
            self.assertFalse(force_data["comment_skipped_idempotent"])
            st_force = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertEqual(len(st_force["comments"]), 2)

            # Tampered reply with --skip-record-receipt must fail real verify_gemini_pr_review_receipt
            r1_tampered = root / "r1_tampered.txt"
            r1_tampered.write_text("Tampered reply text.\nFINAL_VERDICT: APPROVE\n", encoding="utf-8")
            tampered_args = [
                str(r1_tampered) if a == str(r1) else a for a in base_apply_args
            ] + ["--skip-record-receipt"]
            res_tamp = self._run_cli(tampered_args, env_extra=apply_env)
            self.assertNotEqual(res_tamp.returncode, 0)
            self.assertIn("svc-gemini-receipts verify failed", res_tamp.stderr)

    def test_submit_permission_isolation_and_chatgpt_precheck(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo_dir = root / "repo"
            repo_dir.mkdir()
            sha = _init_git_repo(repo_dir, "fix(ci): vm43 permission isolation (#4860)\n")
            pr_body = root / "pr_body.md"
            pr_body_text = "Clean PR body for permission isolation test.\n"
            pr_body.write_text(pr_body_text, encoding="utf-8")
            p1, p2 = root / "p1.txt", root / "p2.txt"
            r1, r2 = root / "r1.txt", root / "r2.txt"
            p1.write_text(f"Review 1 of PR #4860 in oahcom/AiMemoryBrainArchitecture at {sha}.", encoding="utf-8")
            p2.write_text(f"Review 2 of PR #4860 in oahcom/AiMemoryBrainArchitecture at {sha}.", encoding="utf-8")
            r1.write_text("Verified Owner-Reject Isolation cleanly.\nFINAL_VERDICT: APPROVE\n", encoding="utf-8")
            r2.write_text("All checks pass.\nFINAL_VERDICT: APPROVE\n", encoding="utf-8")

            # Privileged DB accessible ONLY to fake_rcpt (simulating root:so-mcp), NOT passed to --session-db
            key_file, priv_db = _create_hmac_key_and_db(root)
            unreadable_db = root / "inaccessible" / "work-items.sqlite3"
            chmod0_db = root / "chmod0.sqlite3"
            chmod0_db.write_bytes(b"")
            chmod0_db.chmod(0o000)
            record_log = root / "record_calls.log"
            state_file = root / "gh_state.json"
            state_file.write_text(json.dumps({"comments": [], "labels": []}), encoding="utf-8")
            fake_bin = root / "bin"
            fake_bin.mkdir()
            _write_exec(
                fake_bin / "gh",
                f"""#!{sys.executable}
import json, sys
from pathlib import Path
state_p = Path({str(state_file)!r})
st = json.loads(state_p.read_text(encoding="utf-8"))
args = sys.argv[1:]
if args[:2] == ["pr", "view"]:
    print(json.dumps({{"body": {pr_body_text!r}, "headRefOid": {sha!r}, "comments": st["comments"], "labels": st["labels"]}}))
elif args[:1] == ["api"] and any("/comments" in a for a in args):
    cs = st["comments"]
    pages = [cs[i:i + 100] for i in range(0, len(cs), 100)] or [[]]
    print(json.dumps(pages))
elif args[:2] == ["pr", "comment"]:
    body = sys.stdin.read()
    url = f"https://github.com/oahcom/AiMemoryBrainArchitecture/pull/4860#issuecomment-{{len(st['comments']) + 1}}"
    st["comments"].append({{"body": body, "url": url}})
    state_p.write_text(json.dumps(st), encoding="utf-8")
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
sub = sys.argv[1]
req = json.loads(sys.stdin.read())
with tempfile.TemporaryDirectory() as td:
    if sub == "record-pr-review":
        with open({str(record_log)!r}, "a", encoding="utf-8") as fh:
            fh.write(req["review_id"] + "\\n")
        pf = Path(td) / "p.txt"; rf = Path(td) / "r.txt"
        pf.write_text(req["prompt"], encoding="utf-8")
        rf.write_text(req["reply"], encoding="utf-8")
        rc = gr.main([
            "record-pr-review", "--session-db", {str(priv_db)!r},
            "--review-id", req["review_id"], "--repo", req["repo"],
            "--pr", str(req["pr_number"]), "--head-sha", req["head_sha"],
            "--reviewer-slot", req["reviewer_slot"],
            "--prompt-file", str(pf), "--reply-file", str(rf),
        ])
        if rc != 0:
            sys.exit(rc)
    elif sub == "verify":
        rec, reason = gr.verify_gemini_pr_review_receipt(
            db_path=Path({str(priv_db)!r}),
            role=req["reviewer_slot"],
            sid=req["review_id"],
            head_sha=req["head_sha"],
            pr_number=int(req["pr_number"]),
            repo=req["repo"],
            expected_prompt_sha256=req["expected_prompt_sha256"],
            expected_reply_sha256=req.get("expected_reply_sha256", ""),
            inline_reply=req["inline_reply"],
        )
        if rec is None:
            print(json.dumps({{"ok": False, "error": reason}}), file=sys.stderr)
            sys.exit(1)
        print(json.dumps({{"ok": True, "verified": req["review_id"]}}))
    else:
        sys.exit(2)
""",
            )
            env_iso = {
                "AIMBA_GEMINI_RECEIPT_HMAC_KEY_FILE": str(key_file),
                "PATH": f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '')}",
                "AIMBA_EVIDENCE_CLI_RECEIPT_CMD": str(fake_rcpt),
                "AIMBA_EVIDENCE_CLI_USE_SUDO": "0",
                "AIMBA_EVIDENCE_CLI_GH_MAX_RETRIES": "0",
            }
            try:
                # 1. Dual Gemini submit --apply succeeds even with nonexistent --session-db
                gemini_args = [
                    "submit", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4860",
                    "--repo-dir", str(repo_dir), "--pr-body-file", str(pr_body),
                    "--worker-session", "gemini-flash-iso1",
                    "--reviewer-1", "gemini-r1-iso1", "--reviewer-2", "gemini-r2-iso1",
                    "--reviewer-1-account", "acct-alpha", "--reviewer-2-account", "acct-beta",
                    "--review-provider", "gemini",
                    "--reviewer-1-prompt-file", str(p1), "--reviewer-1-reply-file", str(r1),
                    "--reviewer-2-prompt-file", str(p2), "--reviewer-2-reply-file", str(r2),
                    "--session-db", str(unreadable_db), "--apply", "--json",
                ]
                res_apply = self._run_cli(gemini_args, env_extra=env_iso)
                self.assertEqual(res_apply.returncode, 0, res_apply.stderr + res_apply.stdout)
                self.assertTrue(json.loads(res_apply.stdout)["ok"])

                # 2. Dual Gemini submit --skip-record-receipt succeeds even with chmod 000 --session-db
                skip_args = [
                    str(chmod0_db) if a == str(unreadable_db) else a for a in gemini_args
                ] + ["--skip-record-receipt"]
                res_skip = self._run_cli(skip_args, env_extra=env_iso)
                self.assertEqual(res_skip.returncode, 0, res_skip.stderr + res_skip.stdout)
                self.assertTrue(json.loads(res_skip.stdout)["ok"])

                # 3. Mixed Gemini + ChatGPT slot with unreadable --session-db MUST fail BEFORE record-pr-review (0 writes)
                before_calls = len(record_log.read_text(encoding="utf-8").splitlines()) if record_log.exists() else 0
                mixed_args = [
                    "submit", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4860",
                    "--repo-dir", str(repo_dir), "--pr-body-file", str(pr_body),
                    "--worker-session", "gemini-flash-iso2",
                    "--reviewer-1", "gemini-r1-iso2", "--reviewer-2", "22222222-3333-4444-5555-666666666666",
                    "--reviewer-1-account", "acct-alpha", "--reviewer-2-account", "acct-beta",
                    "--reviewer-1-provider", "gemini", "--reviewer-2-provider", "chatgpt",
                    "--reviewer-1-prompt-file", str(p1), "--reviewer-1-reply-file", str(r1),
                    "--reviewer-2-prompt-file", str(p2), "--reviewer-2-reply-file", str(r2),
                    "--session-db", str(unreadable_db), "--apply", "--json",
                ]
                res_mixed = self._run_cli(mixed_args, env_extra=env_iso)
                self.assertNotEqual(res_mixed.returncode, 0)
                self.assertIn("not readable", res_mixed.stderr)
                after_calls = len(record_log.read_text(encoding="utf-8").splitlines()) if record_log.exists() else 0
                self.assertEqual(after_calls, before_calls, "record-pr-review must not be invoked when SQLite DB is unreadable")
            finally:
                chmod0_db.chmod(0o600)

    def test_target_repo_preflight_real_scripts_pass_and_reject(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo_dir = root / "target_repo"
            (repo_dir / "scripts" / "ci").mkdir(parents=True)
            sha = _init_git_repo(repo_dir, "docs: target preflight real scripts (#4860)\n")
            # Real check_pr_body_path_claims.py script
            (repo_dir / "scripts" / "ci" / "check_pr_body_path_claims.py").write_text(
                """from __future__ import annotations
from dataclasses import dataclass

@dataclass(frozen=True)
class _ClaimViolation:
    code: str
    raw_expr: str

def extract_claims_and_syntax_violations(body: str):
    if "FORBIDDEN_CLAIM" in body:
        return [], [_ClaimViolation(code="SYNTAX_FORBIDDEN", raw_expr="FORBIDDEN_CLAIM")]
    return ["ok"], []
""",
                encoding="utf-8",
            )
            # Real check_release_boarding_preflight.py script
            (repo_dir / "scripts" / "ci" / "check_release_boarding_preflight.py").write_text(
                """from __future__ import annotations
from dataclasses import dataclass
import json

@dataclass(frozen=True)
class _BoardResult:
    reviewer_1_account: str

def validate_evidence_payload(raw: str):
    obj = json.loads(raw)
    res = _BoardResult(reviewer_1_account=str(obj.get("reviewer_1_account") or ""))
    if res.reviewer_1_account == "blocked-account":
        return None, "boarding rejected blocked-account"
    return obj, None
""",
                encoding="utf-8",
            )
            pr_ok = root / "pr_ok.md"
            pr_bad = root / "pr_bad.md"
            pr_ok.write_text("Normal clean PR body.\n", encoding="utf-8")
            pr_bad.write_text("Contains FORBIDDEN_CLAIM path.\n", encoding="utf-8")
            p1, p2 = root / "p1.txt", root / "p2.txt"
            r1, r2 = root / "r1.txt", root / "r2.txt"
            p1.write_text(f"Review 1 PR #4860 in oahcom/AiMemoryBrainArchitecture at {sha}.", encoding="utf-8")
            p2.write_text(f"Review 2 PR #4860 in oahcom/AiMemoryBrainArchitecture at {sha}.", encoding="utf-8")
            r1.write_text("Pass 1.\nFINAL_VERDICT: APPROVE\n", encoding="utf-8")
            r2.write_text("Pass 2.\nFINAL_VERDICT: APPROVE\n", encoding="utf-8")

            # 1. check_pr_body_path_claims pass & reject via prompt-check
            res_pc_ok = self._run_cli([
                "prompt-check", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4860",
                "--repo-dir", str(repo_dir), "--pr-body-file", str(pr_ok), "--prompt-file", str(p1), "--json",
            ])
            self.assertEqual(res_pc_ok.returncode, 0, res_pc_ok.stderr + res_pc_ok.stdout)
            # Pure UUID worker_session emits explicit so-mcp hint in prompt-check warnings
            res_pc_uuid = self._run_cli([
                "prompt-check", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4860",
                "--repo-dir", str(repo_dir), "--pr-body-file", str(pr_ok), "--prompt-file", str(p1),
                "--worker-session", "11111111-2222-3333-4444-555555555555", "--json",
            ])
            self.assertEqual(res_pc_uuid.returncode, 0, res_pc_uuid.stderr + res_pc_uuid.stdout)
            pc_uuid_data = json.loads(res_pc_uuid.stdout)
            self.assertTrue(any("so-mcp" in w for w in pc_uuid_data.get("warnings", [])), pc_uuid_data)
            res_pc_bad = self._run_cli([
                "prompt-check", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4860",
                "--repo-dir", str(repo_dir), "--pr-body-file", str(pr_bad), "--prompt-file", str(p1), "--json",
            ])
            self.assertNotEqual(res_pc_bad.returncode, 0)
            self.assertIn("SYNTAX_FORBIDDEN", res_pc_bad.stdout)
            # evidence_payload_fingerprint includes reviewer_1_account and reviewer_2_account
            import release_train_evidence_cli as rtp
            fp_base = {"schema_version": 2, "head_sha": sha, "reviewer_1_account": "acct-alpha", "reviewer_2_account": "acct-beta"}
            self.assertNotEqual(
                rtp.evidence_payload_fingerprint(fp_base),
                rtp.evidence_payload_fingerprint({**fp_base, "reviewer_1_account": "acct-gamma"}),
            )

            # 2. check_release_boarding_preflight pass & reject via submit dry-run
            submit_base = [
                "submit", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4860",
                "--repo-dir", str(repo_dir), "--pr-body-file", str(pr_ok),
                "--worker-session", "gemini-flash-tp1",
                "--reviewer-1", "gemini-r1-tp1", "--reviewer-2", "gemini-r2-tp1",
                "--reviewer-2-account", "acct-beta", "--review-provider", "gemini",
                "--reviewer-1-prompt-file", str(p1), "--reviewer-1-reply-file", str(r1),
                "--reviewer-2-prompt-file", str(p2), "--reviewer-2-reply-file", str(r2), "--json",
            ]
            res_sb_ok = self._run_cli([*submit_base, "--reviewer-1-account", "acct-alpha"])
            self.assertEqual(res_sb_ok.returncode, 0, res_sb_ok.stderr + res_sb_ok.stdout)
            res_sb_bad = self._run_cli([*submit_base, "--reviewer-1-account", "blocked-account"])
            self.assertNotEqual(res_sb_bad.returncode, 0)
            self.assertIn("boarding rejected blocked-account", res_sb_bad.stderr)

    def test_submit_p2_hardening_pr_body_mismatch_integration_combine_chatgpt_missing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo_dir = root / "repo"
            repo_dir.mkdir()
            sha = _init_git_repo(repo_dir, "fix(ci): p2 hardening (#4860)\n")
            int_sha = "c" * 40
            pr_body = root / "pr_body.md"
            pr_body.write_text("Local stale PR body.\n", encoding="utf-8")
            p1, p2 = root / "p1.txt", root / "p2.txt"
            r1, r2 = root / "r1.txt", root / "r2.txt"
            # Prompt bound via integration_commit_sha instead of head_sha
            p1.write_text(f"Review 1 PR #4860 in oahcom/AiMemoryBrainArchitecture integration {int_sha}.", encoding="utf-8")
            p2.write_text(f"Review 2 PR #4860 in oahcom/AiMemoryBrainArchitecture integration {int_sha}.", encoding="utf-8")
            r1.write_text("Approved 1.\nFINAL_VERDICT: APPROVE\n", encoding="utf-8")
            r2.write_text("Approved 2.\nFINAL_VERDICT: APPROVE\n", encoding="utf-8")

            # 1. Valid --integration-commit-sha written to payload
            res_int = self._run_cli([
                "submit", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4860",
                "--repo-dir", str(repo_dir), "--pr-body-file", str(pr_body),
                "--integration-commit-sha", int_sha,
                "--worker-session", "gemini-flash-p2",
                "--reviewer-1", "gemini-r1-p2", "--reviewer-2", "gemini-r2-p2",
                "--reviewer-1-account", "acct-alpha", "--reviewer-2-account", "acct-beta",
                "--review-provider", "gemini",
                "--reviewer-1-prompt-file", str(p1), "--reviewer-1-reply-file", str(r1),
                "--reviewer-2-prompt-file", str(p2), "--reviewer-2-reply-file", str(r2), "--json",
            ])
            self.assertEqual(res_int.returncode, 0, res_int.stderr + res_int.stdout)
            self.assertEqual(json.loads(res_int.stdout)["payload"]["integration_commit_sha"], int_sha)

            # 2. Invalid --combine-with-commit SHA rejected fail-closed
            res_bad_comb = self._run_cli([
                "submit", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4860",
                "--repo-dir", str(repo_dir), "--pr-body-file", str(pr_body),
                "--combine-with-commit", "not-a-40-hex-sha",
                "--worker-session", "gemini-flash-p2",
                "--reviewer-1", "gemini-r1-p2", "--reviewer-2", "gemini-r2-p2",
                "--reviewer-1-account", "acct-alpha", "--reviewer-2-account", "acct-beta",
                "--review-provider", "gemini",
                "--reviewer-1-prompt-file", str(p1), "--reviewer-1-reply-file", str(r1),
                "--reviewer-2-prompt-file", str(p2), "--reviewer-2-reply-file", str(r2), "--json",
            ])
            self.assertNotEqual(res_bad_comb.returncode, 0)
            self.assertIn("invalid --combine-with-commit", res_bad_comb.stderr)

            # 3. Exceeding MAX_COMBINE_UNIT_COMMITS - 1 via CLI --combine-with-commit rejected
            six_flags: list[str] = []
            for i in range(1, 7):
                six_flags.extend(["--combine-with-commit", f"{i}" * 40])
            res_six_comb = self._run_cli([
                "submit", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4860",
                "--repo-dir", str(repo_dir), "--pr-body-file", str(pr_body),
                *six_flags,
                "--worker-session", "gemini-flash-p2",
                "--reviewer-1", "gemini-r1-p2", "--reviewer-2", "gemini-r2-p2",
                "--reviewer-1-account", "acct-alpha", "--reviewer-2-account", "acct-beta",
                "--review-provider", "gemini",
                "--reviewer-1-prompt-file", str(p1), "--reviewer-1-reply-file", str(r1),
                "--reviewer-2-prompt-file", str(p2), "--reviewer-2-reply-file", str(r2), "--json",
            ])
            self.assertNotEqual(res_six_comb.returncode, 0)
            self.assertIn("exceeds limit", res_six_comb.stderr)

            # 4. ChatGPT provider missing prompt/reply file fails closed with explicit flag message
            res_cgpt_missing = self._run_cli([
                "submit", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4860",
                "--repo-dir", str(repo_dir), "--pr-body-file", str(pr_body),
                "--worker-session", "11111111-2222-3333-4444-555555555555",
                "--reviewer-1", "22222222-3333-4444-5555-666666666666",
                "--reviewer-2", "33333333-4444-5555-6666-777777777777",
                "--reviewer-1-account", "acct-alpha", "--reviewer-2-account", "acct-beta",
                "--review-provider", "chatgpt", "--json",
            ])
            self.assertNotEqual(res_cgpt_missing.returncode, 0)
            self.assertIn("--reviewer-1-prompt-file", res_cgpt_missing.stderr)

            # 5. apply=True with --pr-body-file SHA mismatch against live GitHub PR body fails closed
            fake_bin = root / "bin"
            fake_bin.mkdir()
            _write_exec(
                fake_bin / "gh",
                f"""#!{sys.executable}
import json, sys
if sys.argv[1:2] == ["api"] and any("/comments" in a for a in sys.argv[1:]):
    print(json.dumps([[]]))
    sys.exit(0)
print(json.dumps({{"body": "LIVE DIFFERENT REMOTE PR BODY\\n", "headRefOid": {sha!r}, "comments": [], "labels": []}}))
""",
            )
            res_mismatch = self._run_cli([
                "submit", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4860",
                "--repo-dir", str(repo_dir), "--pr-body-file", str(pr_body),
                "--integration-commit-sha", int_sha,
                "--worker-session", "gemini-flash-p2",
                "--reviewer-1", "gemini-r1-p2", "--reviewer-2", "gemini-r2-p2",
                "--reviewer-1-account", "acct-alpha", "--reviewer-2-account", "acct-beta",
                "--review-provider", "gemini",
                "--reviewer-1-prompt-file", str(p1), "--reviewer-1-reply-file", str(r1),
                "--reviewer-2-prompt-file", str(p2), "--reviewer-2-reply-file", str(r2),
                "--apply", "--json",
            ], env_extra={"PATH": f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '')}"})
            self.assertNotEqual(res_mismatch.returncode, 0)
            self.assertIn("does not match live GitHub PR body SHA256", res_mismatch.stderr)

    def test_prompt_check_combine_trailer_branch_commit_without_trailer_passes_and_conflict_fails(self) -> None:
        comb_a = "a" * 40
        comb_b = "b" * 40
        with tempfile.TemporaryDirectory(prefix="art_r3_comb_") as td:
            root = Path(td)
            # Realistic feature branch head commit (like AMBA #4858): empty body, no Aimba-Combine-With-Commit in %B
            repo_plain = root / "repo_plain"; repo_plain.mkdir()
            sha_plain = _init_git_repo(repo_plain, "fix(ci): combine replay (#4858)")
            pr_body = root / "pr_body.md"
            pr_body.write_text(
                f"Summary for PR #4858.\n\nAimba-Combine-With-Commit: {comb_a}\nAimba-Combine-With-Commit: {comb_b}\n",
                encoding="utf-8",
            )
            prompt = root / "prompt.txt"
            prompt.write_text(
                f"Review oahcom/AiMemoryBrainArchitecture PR #4858 at {sha_plain}.\n"
                f"Combine with {comb_a} and {comb_b}.\n",
                encoding="utf-8",
            )
            res_ok = self._run_cli([
                "prompt-check", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4858",
                "--repo-dir", str(repo_plain), "--pr-body-file", str(pr_body),
                "--prompt-file", str(prompt), "--json",
            ])
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr + res_ok.stdout)
            out_ok = json.loads(res_ok.stdout)
            self.assertTrue(out_ok["ok"])
            self.assertEqual(out_ok["commit_message_source"], "git")
            self.assertEqual(out_ok["combine_with_commits"], [comb_a, comb_b])

            # Branch commit explicitly carrying malformed or conflicting Aimba-Combine-With-Commit must still fail closed
            repo_bad = root / "repo_bad"; repo_bad.mkdir()
            _init_git_repo(repo_bad, "fix(ci): bad trailer\n\nAimba-Combine-With-Commit: not-a-sha\n")
            res_mal = self._run_cli([
                "prompt-check", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4858",
                "--repo-dir", str(repo_bad), "--pr-body-file", str(pr_body), "--json",
            ])
            self.assertNotEqual(res_mal.returncode, 0)
            self.assertIn("malformed Aimba-Combine-With-Commit", res_mal.stdout)

            repo_conflict = root / "repo_conflict"; repo_conflict.mkdir()
            _init_git_repo(repo_conflict, f"fix(ci): conflict\n\nAimba-Combine-With-Commit: {comb_a}\n")
            res_conf = self._run_cli([
                "prompt-check", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4858",
                "--repo-dir", str(repo_conflict), "--pr-body-file", str(pr_body), "--json",
            ])
            self.assertNotEqual(res_conf.returncode, 0)
            self.assertIn("mismatch with PR body", res_conf.stdout)

    def test_submit_strict_idempotency_repost_on_new_reviewers_or_pr_body_and_invalid_integration_sha(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art_r3_idem_") as td:
            root = Path(td)
            repo_dir = root / "repo"; repo_dir.mkdir()
            sha = _init_git_repo(repo_dir, "feat: strict idempotency test")
            pr_body_v1 = root / "pr_v1.md"
            pr_body_v1.write_text("PR body v1\n", encoding="utf-8")
            pr_body_v2 = root / "pr_v2.md"
            pr_body_v2.write_text("PR body v2 updated\n", encoding="utf-8")

            p1, r1, p2, r2 = root / "p1.txt", root / "r1.txt", root / "p2.txt", root / "r2.txt"
            p1.write_text(f"Review oahcom/AiMemoryBrainArchitecture PR #4860 head {sha} slot 1.\n", encoding="utf-8")
            r1.write_text("R1 round 1 review.\nFINAL_VERDICT: APPROVE\n", encoding="utf-8")
            p2.write_text(f"Review oahcom/AiMemoryBrainArchitecture PR #4860 head {sha} slot 2.\n", encoding="utf-8")
            r2.write_text("R2 round 1 review.\nFINAL_VERDICT: APPROVE\n", encoding="utf-8")

            # Invalid --integration-commit-sha must report integration_commit_sha, not head_sha
            res_bad_int = self._run_cli([
                "submit", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4860",
                "--repo-dir", str(repo_dir), "--pr-body-file", str(pr_body_v1),
                "--integration-commit-sha", "not-a-valid-sha",
                "--worker-session", "gemini-flash-r3",
                "--reviewer-1", "gemini-r1-round1", "--reviewer-2", "gemini-r2-round1",
                "--reviewer-1-account", "acct-a", "--reviewer-2-account", "acct-b",
                "--review-provider", "gemini",
                "--reviewer-1-prompt-file", str(p1), "--reviewer-1-reply-file", str(r1),
                "--reviewer-2-prompt-file", str(p2), "--reviewer-2-reply-file", str(r2),
                "--json",
            ])
            self.assertNotEqual(res_bad_int.returncode, 0)
            self.assertIn("integration_commit_sha must be a 40-char hex SHA", res_bad_int.stderr)

            db_path = root / "receipts.sqlite3"
            sqlite3.connect(db_path).close()
            key_file = root / "hmac.key"
            key_file.write_text("r3-strict-idem-hmac-key-0123456789abcdef\n", encoding="utf-8")
            os.chmod(key_file, 0o600)
            state_file = root / "gh_state.json"
            state_file.write_text(json.dumps({
                "title": "feat: strict idempotency test",
                "body": pr_body_v1.read_text(encoding="utf-8"),
                "headRefOid": sha, "comments": [], "labels": [],
            }), encoding="utf-8")

            fake_bin = root / "bin"
            fake_bin.mkdir()
            _write_exec(
                fake_bin / "gh",
                f"""#!{sys.executable}
import json, sys
from pathlib import Path
st_p = Path({str(state_file)!r})
st = json.loads(st_p.read_text(encoding="utf-8"))
if sys.argv[1:3] == ["pr", "view"]:
    print(json.dumps(st))
elif sys.argv[1:2] == ["api"] and any("/comments" in a for a in sys.argv[1:]):
    cs = st["comments"]
    pages = [cs[i:i + 100] for i in range(0, len(cs), 100)] or [[]]
    print(json.dumps(pages))
elif sys.argv[1:3] == ["pr", "comment"]:
    body = sys.stdin.read()
    url = f"https://github.com/oahcom/AiMemoryBrainArchitecture/pull/4860#issuecomment-{{len(st['comments']) + 1}}"
    st["comments"].append({{"url": url, "body": body}})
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

            def _run_apply(r1_id: str, r2_id: str, body_file: Path, *, skip_rec: bool = False) -> dict:
                args = [
                    "submit", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4860",
                    "--repo-dir", str(repo_dir), "--pr-body-file", str(body_file),
                    "--worker-session", "gemini-flash-r3",
                    "--reviewer-1", r1_id, "--reviewer-2", r2_id,
                    "--reviewer-1-account", "acct-a", "--reviewer-2-account", "acct-b",
                    "--review-provider", "gemini",
                    "--reviewer-1-prompt-file", str(p1), "--reviewer-1-reply-file", str(r1),
                    "--reviewer-2-prompt-file", str(p2), "--reviewer-2-reply-file", str(r2),
                    "--session-db", str(db_path), "--apply", "--json",
                ]
                if skip_rec:
                    args.append("--skip-record-receipt")
                res = self._run_cli(args, env_extra=env)
                self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
                return json.loads(res.stdout)

            # (a) First publish posts comment #1; exact same retry skips idempotently
            out1 = _run_apply("gemini-r1-round1", "gemini-r2-round1", pr_body_v1)
            self.assertFalse(out1["comment_skipped_idempotent"])
            self.assertEqual(len(json.loads(state_file.read_text(encoding="utf-8"))["comments"]), 1)

            out1_retry = _run_apply("gemini-r1-round1", "gemini-r2-round1", pr_body_v1, skip_rec=True)
            self.assertTrue(out1_retry["comment_skipped_idempotent"])
            self.assertEqual(len(json.loads(state_file.read_text(encoding="utf-8"))["comments"]), 1)

            # (b) Same head_sha with brand-new R1/R2 sessions MUST NOT silently skip; posts comment #2
            out2 = _run_apply("gemini-r1-round2", "gemini-r2-round2", pr_body_v1)
            self.assertFalse(out2["comment_skipped_idempotent"])
            self.assertEqual(len(json.loads(state_file.read_text(encoding="utf-8"))["comments"]), 2)

            # (c) Same head_sha and reviewers but updated verified_pr_body_sha256 MUST NOT skip; posts comment #3
            st = json.loads(state_file.read_text(encoding="utf-8"))
            st["body"] = pr_body_v2.read_text(encoding="utf-8")
            state_file.write_text(json.dumps(st), encoding="utf-8")
            out3 = _run_apply("gemini-r1-round2", "gemini-r2-round2", pr_body_v2, skip_rec=True)
            self.assertFalse(out3["comment_skipped_idempotent"])
            self.assertEqual(len(json.loads(state_file.read_text(encoding="utf-8"))["comments"]), 3)




# --- Merged from test_publish_review_evidence_cli_r4.py (Issue #488) ---

def _r4_create_somcp_db(db_path: Path, *, worker_uuid: str | None = None) -> None:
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


def _r4_make_fake_env(root: Path, *, db_path: Path, sha: str, pr_body_text: str) -> tuple[dict[str, str], Path, Path]:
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
elif sys.argv[1:2] == ["api"] and any("/comments" in a for a in sys.argv[1:]):
    cs = st["comments"]
    pages = [cs[i:i + 100] for i in range(0, len(cs), 100)] or [[]]
    print(json.dumps(pages))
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


def _r4_record_call_count(record_log: Path) -> int:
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
            [sys.executable, str(CLI_PATH), *args],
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
            env_miss, log_miss, _ = _r4_make_fake_env(root / "m", db_path=missing_db, sha=sha, pr_body_text=pr_body_text)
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
            self.assertEqual(_r4_record_call_count(log_miss), 0)

            # (b) SQLite readable but missing worker UUID record -> fail-closed & 0 record-pr-review calls
            empty_dir = root / "empty"
            empty_dir.mkdir()
            empty_db = empty_dir / "work-items.sqlite3"
            _r4_create_somcp_db(empty_db, worker_uuid=None)
            env_empty, log_empty, _ = _r4_make_fake_env(empty_dir, db_path=empty_db, sha=sha, pr_body_text=pr_body_text)
            res_empty = self._run_cli([*base_args, "--session-db", str(empty_db)], env_extra=env_empty)
            self.assertNotEqual(res_empty.returncode, 0)
            self.assertIn("has no succeeded execution record in so-mcp", res_empty.stderr)
            self.assertEqual(_r4_record_call_count(log_empty), 0)

            # (c) SQLite has valid succeeded worker UUID record -> passes & publishes
            ok_dir = root / "ok"
            ok_dir.mkdir()
            ok_db = ok_dir / "work-items.sqlite3"
            _r4_create_somcp_db(ok_db, worker_uuid=worker_uuid)
            env_ok, log_ok, state_ok = _r4_make_fake_env(ok_dir, db_path=ok_db, sha=sha, pr_body_text=pr_body_text)
            res_ok = self._run_cli([*base_args, "--session-db", str(ok_db)], env_extra=env_ok)
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr + res_ok.stdout)
            out_ok = json.loads(res_ok.stdout)
            self.assertTrue(out_ok["ok"])
            self.assertEqual(out_ok["payload"]["worker_session"], worker_uuid)
            self.assertEqual(_r4_record_call_count(log_ok), 2)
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
            _r4_create_somcp_db(db1)
            env1, log1, _ = _r4_make_fake_env(d1, db_path=db1, sha=sha, pr_body_text=pr_body_text)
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
            self.assertEqual(_r4_record_call_count(log1), 0)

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
            _r4_create_somcp_db(db2)
            env2, log2, _ = _r4_make_fake_env(d2, db_path=db2, sha=sha, pr_body_text=pr_body_text)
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
            self.assertEqual(_r4_record_call_count(log2), 0)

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
            _r4_create_somcp_db(db_int)
            env_int, log_int, _ = _r4_make_fake_env(d_int, db_path=db_int, sha=sha, pr_body_text=pr_body_text)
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
            self.assertEqual(_r4_record_call_count(log_int), 0)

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

    def test_top_level_help_epilog_and_label_failure_skip_record_hint(self) -> None:
        help_proc = subprocess.run(
            [sys.executable, str(CLI_PATH), "--help"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(help_proc.returncode, 0, help_proc.stderr)
        self.assertIn("prompt-check --help", help_proc.stdout)
        self.assertIn("submit --help", help_proc.stdout)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo_dir = root / "repo"
            repo_dir.mkdir()
            sha = _init_git_repo(repo_dir, "feat: label failure hint test")
            db_path = root / "work-items.sqlite3"
            _r4_create_somcp_db(db_path)
            pr_body_text = "## Summary\n- Test label failure hint\n"
            env, _state_file, _record_log = _r4_make_fake_env(root, db_path=db_path, sha=sha, pr_body_text=pr_body_text)
            # Override fake gh to fail on `pr edit --add-label`
            gh_path = Path(env["PATH"].split(os.pathsep)[0]) / "gh"
            gh_src = gh_path.read_text(encoding="utf-8")
            gh_src = gh_src.replace(
                'if args[:2] == ["pr", "edit"]:',
                'if args[:2] == ["pr", "edit"]:\n    sys.stderr.write("HTTP 403 label denied\\n")\n    raise SystemExit(1)\nif False:',
                1,
            )
            gh_path.write_text(gh_src, encoding="utf-8")
            p1 = root / "p1.txt"
            p2 = root / "p2.txt"
            r1 = root / "r1.txt"
            r2 = root / "r2.txt"
            p1.write_text(f"Review oahcom/AiMemoryBrainArchitecture PR #77 head {sha}", encoding="utf-8")
            p2.write_text(f"Independent review oahcom/AiMemoryBrainArchitecture PR #77 head {sha}", encoding="utf-8")
            r1.write_text("Reviewer 1 independent check OK.\nFinal Verdict: APPROVE\n", encoding="utf-8")
            r2.write_text("Reviewer 2 independent check OK.\nFinal Verdict: APPROVE\n", encoding="utf-8")
            proc = subprocess.run(
                [
                    sys.executable, str(CLI_PATH), "submit",
                    "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "77",
                    "--repo-dir", str(repo_dir), "--head-sha", sha,
                    "--worker-session", "opencode-worker-label-hint",
                    "--reviewer-1", "gemini-r1-label-hint", "--reviewer-2", "gemini-r2-label-hint",
                    "--reviewer-1-account", "acct-a", "--reviewer-2-account", "acct-b",
                    "--reviewer-1-prompt-file", str(p1), "--reviewer-1-reply-file", str(r1),
                    "--reviewer-2-prompt-file", str(p2), "--reviewer-2-reply-file", str(r2),
                    "--review-provider", "gemini", "--session-db", str(db_path),
                    "--apply", "--add-ready-label", "--json",
                ],
                env=env, capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("--skip-record-receipt", proc.stderr)

    def test_p2_4_paginated_over_100_comments_and_idempotent_label_resume_skips_duplicate_record(self) -> None:
        """Verify #488 P2-4: >100 PR comments pagination via list_pr_comments & idempotent receipt verify-first."""
        with tempfile.TemporaryDirectory(prefix="art_p2_4_") as td:
            root = Path(td)
            repo_dir = root / "repo"
            repo_dir.mkdir()
            sha = _init_git_repo(repo_dir, "feat: p2-4 paginated comments and idempotent resume")
            db_path = root / "work-items.sqlite3"
            _r4_create_somcp_db(db_path)
            pr_body_text = "## Summary\n- Paginated >100 comments & idempotent receipt test\n"
            env, record_log, state_file = _r4_make_fake_env(root, db_path=db_path, sha=sha, pr_body_text=pr_body_text)

            # Seed 110 unrelated comments BEFORE evidence comment so evidence lands on page 2 (>100),
            # and configure fake gh `pr edit` to fail once (simulating label failure after comment post).
            st = json.loads(state_file.read_text(encoding="utf-8"))
            st["comments"] = [
                {"html_url": f"https://github.com/oahcom/AiMemoryBrainArchitecture/pull/4860#issuecomment-{i}", "body": f"noise comment {i}"}
                for i in range(1, 111)
            ]
            st["fail_label_once"] = True
            state_file.write_text(json.dumps(st), encoding="utf-8")

            gh_path = Path(env["PATH"].split(os.pathsep)[0]) / "gh"
            _write_exec(
                gh_path,
                f"""#!{sys.executable}
import json, sys
from pathlib import Path
st_p = Path({str(state_file)!r})
st = json.loads(st_p.read_text(encoding="utf-8"))
args = sys.argv[1:]
if args[:2] == ["pr", "view"]:
    # Explicitly omit comments from pr view to prove fetch_pr_snapshot_via_gh relies on paginated REST API.
    print(json.dumps({{"title": st["title"], "body": st["body"], "headRefOid": st["headRefOid"], "labels": st["labels"]}}))
elif args[:1] == ["api"] and any("/comments" in a for a in args):
    assert "--paginate" in args and "--slurp" in args, f"expected --paginate --slurp, got {{args}}"
    cs = st["comments"]
    pages = [cs[i:i + 100] for i in range(0, len(cs), 100)] or [[]]
    print(json.dumps(pages))
elif args[:2] == ["pr", "comment"]:
    url = f"https://github.com/oahcom/AiMemoryBrainArchitecture/pull/4860#issuecomment-{{len(st['comments']) + 1}}"
    st["comments"].append({{"html_url": url, "url": f"https://api.github.com/comments/{{len(st['comments']) + 1}}", "body": sys.stdin.read()}})
    st_p.write_text(json.dumps(st), encoding="utf-8")
    print(url)
elif args[:2] == ["pr", "edit"]:
    if st.get("fail_label_once"):
        st["fail_label_once"] = False
        st_p.write_text(json.dumps(st), encoding="utf-8")
        print("HTTP 422 simulated label failure", file=sys.stderr)
        sys.exit(1)
    st["labels"].append({{"name": "ready-for-release"}})
    st_p.write_text(json.dumps(st), encoding="utf-8")
    print("labeled")
else:
    sys.exit(2)
""",
            )

            p1, p2, r1, r2 = root / "p1.txt", root / "p2.txt", root / "r1.txt", root / "r2.txt"
            p1.write_text(f"Review oahcom/AiMemoryBrainArchitecture PR #4860 head {sha}", encoding="utf-8")
            p2.write_text(f"Independent review oahcom/AiMemoryBrainArchitecture PR #4860 head {sha}", encoding="utf-8")
            r1.write_text("Reviewer 1 check OK.\nFINAL_VERDICT: APPROVE\n", encoding="utf-8")
            r2.write_text("Reviewer 2 check OK.\nFINAL_VERDICT: APPROVE\n", encoding="utf-8")

            base_cmd = [
                sys.executable, str(CLI_PATH), "submit",
                "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4860",
                "--repo-dir", str(repo_dir), "--head-sha", sha,
                "--worker-session", "opencode-worker-p2-4",
                "--reviewer-1", "gemini-r1-p2-4", "--reviewer-2", "gemini-r2-p2-4",
                "--reviewer-1-account", "acct-a", "--reviewer-2-account", "acct-b",
                "--reviewer-1-prompt-file", str(p1), "--reviewer-1-reply-file", str(r1),
                "--reviewer-2-prompt-file", str(p2), "--reviewer-2-reply-file", str(r2),
                "--review-provider", "gemini", "--session-db", str(db_path),
                "--apply", "--add-ready-label", "--json",
            ]

            # Run 1: records 2 receipts, posts comment #111 (page 2), then fails on label.
            res1 = subprocess.run(base_cmd, env=env, capture_output=True, text=True, check=False)
            self.assertNotEqual(res1.returncode, 0)
            self.assertEqual(len(json.loads(state_file.read_text(encoding="utf-8"))["comments"]), 111)
            def _count_rec() -> int:
                if not record_log.is_file():
                    return 0
                return sum(
                    1 for line in record_log.read_text(encoding="utf-8").splitlines()
                    if line.strip() and json.loads(line).get("subcommand") == "record-pr-review"
                )
            rec_count_1 = _count_rec()
            self.assertEqual(rec_count_1, 2)

            # Run 2: exact idempotent re-run WITHOUT --skip-record-receipt.
            # Must find existing evidence comment on page 2 (>100 comments), skip duplicate
            # record-pr-review (verify-first passed), skip duplicate comment, and add label!
            res2 = subprocess.run(base_cmd, env=env, capture_output=True, text=True, check=False)
            self.assertEqual(res2.returncode, 0, res2.stderr + res2.stdout)
            out2 = json.loads(res2.stdout)
            self.assertTrue(out2["comment_skipped_idempotent"])
            self.assertTrue(out2["label_added"])
            self.assertEqual(
                out2["comment_url"],
                "https://github.com/oahcom/AiMemoryBrainArchitecture/pull/4860#issuecomment-111",
            )
            self.assertEqual(len(json.loads(state_file.read_text(encoding="utf-8"))["comments"]), 111)
            rec_count_2 = _count_rec()
            self.assertEqual(rec_count_2, rec_count_1, "idempotent resume must not invoke duplicate record-pr-review")

            # Run 3: Fail-closed check — missing receipt with --skip-record-receipt MUST fail.
            cmd_missing = [
                *base_cmd, "--skip-record-receipt",
            ]
            idx_r1 = cmd_missing.index("gemini-r1-p2-4")
            cmd_missing[idx_r1] = "gemini-r1-nonexistent"
            res3 = subprocess.run(cmd_missing, env=env, capture_output=True, text=True, check=False)
            self.assertNotEqual(res3.returncode, 0)
            self.assertIn("svc-gemini-receipts verify failed", res3.stderr)

    def test_load_evidence_cli_config_bool_envs(self) -> None:
        import release_train_evidence_cli as cli_mod

        cfg_default = cli_mod.load_evidence_cli_config({})
        self.assertIs(cfg_default["use_sudo"], True)
        self.assertIs(cfg_default["enable_target_preflight"], True)

        for raw_true in ("1", "true", "TRUE"):
            cfg_t = cli_mod.load_evidence_cli_config({
                "AIMBA_EVIDENCE_CLI_USE_SUDO": raw_true,
                "AIMBA_EVIDENCE_CLI_ENABLE_TARGET_PREFLIGHT": raw_true,
            })
            self.assertIs(cfg_t["use_sudo"], True)
            self.assertIs(cfg_t["enable_target_preflight"], True)

        for raw_false in ("0", "false", "FALSE"):
            cfg_f = cli_mod.load_evidence_cli_config({
                "AIMBA_EVIDENCE_CLI_USE_SUDO": raw_false,
                "AIMBA_EVIDENCE_CLI_ENABLE_TARGET_PREFLIGHT": raw_false,
            })
            self.assertIs(cfg_f["use_sudo"], False)
            self.assertIs(cfg_f["enable_target_preflight"], False)

        for var_name in ("AIMBA_EVIDENCE_CLI_USE_SUDO", "AIMBA_EVIDENCE_CLI_ENABLE_TARGET_PREFLIGHT"):
            for bad_val in ("invalid", "2", "yes", "no"):
                with self.assertRaises(cli_mod.EvidenceCliError) as ctx:
                    cli_mod.load_evidence_cli_config({var_name: bad_val})
                self.assertEqual(ctx.exception.error_kind, "evidence_validation_error")
                self.assertIn(var_name, str(ctx.exception))

    def test_provider_contract_per_slot_gemini_mixed_local_verify_and_safe_id_guards(self) -> None:
        import release_train_evidence as ev_mod
        import release_train_evidence_cli as cli_mod

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo_dir = root / "repo"
            repo_dir.mkdir()
            sha = _init_git_repo(repo_dir, "fix(ci): provider contract regression (#4890)\n")
            pr_body = root / "pr_body.md"
            pr_body_text = "Verified provider contract fix in scripts/ci/release_train_evidence_cli.py.\n"
            pr_body.write_text(pr_body_text, encoding="utf-8")
            p1, p2 = root / "p1.txt", root / "p2.txt"
            r1, r2 = root / "r1.txt", root / "r2.txt"
            p1.write_text(f"Independent review 1 of PR #4890 in oahcom/AiMemoryBrainArchitecture at {sha}.", encoding="utf-8")
            p2.write_text(f"Independent review 2 of PR #4890 in oahcom/AiMemoryBrainArchitecture at {sha}.", encoding="utf-8")
            r1.write_text("Reviewer 1 verified all invariants cleanly.\nFINAL_VERDICT: APPROVE\n", encoding="utf-8")
            r2.write_text("Reviewer 2 verified all invariants independently.\nFINAL_VERDICT: APPROVE\n", encoding="utf-8")

            key_file, db_path = _create_hmac_key_and_db(root)
            chatgpt_r2 = "22222222-3333-4444-5555-666666666666"
            con = sqlite3.connect(str(db_path))
            try:
                con.execute(
                    "INSERT INTO chatgpt_jobs (conversation_id, operation, status, arguments_json, result_json) VALUES (?, ?, ?, ?, ?)",
                    (chatgpt_r2, "session.create", "succeeded", "{}", "{}"),
                )
                con.execute(
                    "INSERT INTO chatgpt_jobs (conversation_id, operation, status, arguments_json, result_json) VALUES (?, ?, ?, ?, ?)",
                    (
                        chatgpt_r2,
                        "session.send",
                        "succeeded",
                        json.dumps({"prompt": p2.read_text(encoding="utf-8")}),
                        json.dumps({
                            "reply_state": "captured",
                            "receipt_durable": True,
                            "reply_sha256": ev_mod.sha256_text(r2.read_text(encoding="utf-8")),
                        }),
                    ),
                )
                con.commit()
            finally:
                con.close()

            fake_bin = root / "bin"
            fake_bin.mkdir()
            state_file = root / "gh_state.json"
            state_file.write_text(json.dumps({"comments": [], "labels": []}), encoding="utf-8")
            _write_exec(
                fake_bin / "gh",
                f"""#!{sys.executable}
import json, sys
from pathlib import Path
state_p = Path({str(state_file)!r})
st = json.loads(state_p.read_text(encoding="utf-8"))
args = sys.argv[1:]
if args[:2] == ["pr", "view"]:
    print(json.dumps({{"body": {pr_body_text!r}, "headRefOid": {sha!r}, "comments": st["comments"], "labels": st["labels"]}}))
elif args[:1] == ["api"] and any("/comments" in a for a in args):
    print(json.dumps([st["comments"]]))
elif args[:2] == ["pr", "comment"]:
    url = f"https://github.com/oahcom/AiMemoryBrainArchitecture/pull/4890#issuecomment-{{len(st['comments']) + 1}}"
    st["comments"].append({{"body": sys.stdin.read(), "url": url}})
    state_p.write_text(json.dumps(st), encoding="utf-8")
    print(url)
else:
    sys.exit(2)
""",
            )
            fake_rcpt = _write_exec(
                fake_bin / "svc-gemini-receipts",
                f"""#!{sys.executable}
import json, re, sys, tempfile
from pathlib import Path
sys.path.insert(0, {str(CI_DIR)!r})
import release_train_receipt_ledger as gr
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{{1,127}}$")
sub = sys.argv[1]
req = json.loads(sys.stdin.read())
if not SAFE_ID_RE.fullmatch(str(req.get("review_id") or "")):
    print(f"DENIED: review_id: invalid ({{req.get('review_id')!r}})", file=sys.stderr)
    sys.exit(3)
with tempfile.TemporaryDirectory() as td:
    if sub == "record-pr-review":
        pf = Path(td) / "p.txt"; rf = Path(td) / "r.txt"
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
            expected_reply_sha256=req.get("expected_reply_sha256", ""),
            inline_reply=req["inline_reply"],
        )
        if rec is None:
            print(json.dumps({{"ok": False, "error": reason}}), file=sys.stderr)
            sys.exit(1)
        print(json.dumps({{"ok": True, "verified": req["review_id"]}}))
    else:
        sys.exit(2)
""",
            )
            env_real = {
                "AIMBA_GEMINI_RECEIPT_HMAC_KEY_FILE": str(key_file),
                "PATH": f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '')}",
                "AIMBA_EVIDENCE_CLI_RECEIPT_CMD": str(fake_rcpt),
                "AIMBA_EVIDENCE_CLI_USE_SUDO": "0",
                "AIMBA_EVIDENCE_CLI_GH_MAX_RETRIES": "0",
            }

            # (a) --reviewer-1-provider gemini --reviewer-2-provider gemini WITHOUT --review-provider
            # Must emit review_provider="gemini" AND pass real owner_gate verify_review_sessions_with_providers!
            res_dual_per_slot = self._run_cli([
                "submit", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4890",
                "--repo-dir", str(repo_dir), "--pr-body-file", str(pr_body),
                "--worker-session", "gemini-worker-4890a",
                "--reviewer-1", "gemini-r1-4890a", "--reviewer-2", "gemini-r2-4890a",
                "--reviewer-1-account", "acct-alpha", "--reviewer-2-account", "acct-beta",
                "--reviewer-1-provider", "gemini", "--reviewer-2-provider", "gemini",
                "--reviewer-1-prompt-file", str(p1), "--reviewer-1-reply-file", str(r1),
                "--reviewer-2-prompt-file", str(p2), "--reviewer-2-reply-file", str(r2),
                "--session-db", str(db_path), "--apply", "--json",
            ], env_extra=env_real)
            self.assertEqual(res_dual_per_slot.returncode, 0, res_dual_per_slot.stderr + res_dual_per_slot.stdout)
            out_a = json.loads(res_dual_per_slot.stdout)
            self.assertEqual(out_a["payload"].get("review_provider"), "gemini")
            prev_hmac = os.environ.get("AIMBA_GEMINI_RECEIPT_HMAC_KEY_FILE")
            os.environ["AIMBA_GEMINI_RECEIPT_HMAC_KEY_FILE"] = str(key_file)
            try:
                sv_real = ev_mod.make_sqlite_session_verifier(db_path, repo="oahcom/AiMemoryBrainArchitecture")
                ok_og, reason_og = ev_mod.verify_review_evidence(
                    [out_a["comment_body"]], sha, session_verifier=sv_real,
                    pr_number=4890, repo="oahcom/AiMemoryBrainArchitecture", min_schema_version=2,
                )
                self.assertTrue(ok_og, f"owner_gate verifier rejected dual per-slot gemini comment: {reason_og}")
            finally:
                if prev_hmac is None:
                    os.environ.pop("AIMBA_GEMINI_RECEIPT_HMAC_KEY_FILE", None)
                else:
                    os.environ["AIMBA_GEMINI_RECEIPT_HMAC_KEY_FILE"] = prev_hmac

            # (b) Mixed providers: gemini + chatgpt
            res_mixed = self._run_cli([
                "submit", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4890",
                "--repo-dir", str(repo_dir), "--pr-body-file", str(pr_body),
                "--worker-session", "gemini-worker-4890b",
                "--reviewer-1", "gemini-r1-4890b", "--reviewer-2", chatgpt_r2,
                "--reviewer-1-account", "acct-alpha", "--reviewer-2-account", "acct-beta",
                "--reviewer-1-provider", "gemini", "--reviewer-2-provider", "chatgpt",
                "--reviewer-1-prompt-file", str(p1), "--reviewer-1-reply-file", str(r1),
                "--reviewer-2-prompt-file", str(p2), "--reviewer-2-reply-file", str(r2),
                "--session-db", str(db_path), "--apply", "--json",
            ], env_extra=env_real)
            self.assertEqual(res_mixed.returncode, 0, res_mixed.stderr + res_mixed.stdout)
            out_b = json.loads(res_mixed.stdout)
            self.assertEqual(out_b["payload"].get("reviewer_1_provider"), "gemini")
            self.assertEqual(out_b["payload"].get("reviewer_2_provider"), "chatgpt")
            self.assertNotIn("review_provider", out_b["payload"])

            # (c) Fail-closed local rejection when non-UUID reviewer is submitted without gemini provider
            res_no_prov = self._run_cli([
                "submit", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4890",
                "--repo-dir", str(repo_dir), "--pr-body-file", str(pr_body),
                "--worker-session", "gemini-worker-4890c",
                "--reviewer-1", "gemini-r1-4890c", "--reviewer-2", "gemini-r2-4890c",
                "--reviewer-1-account", "acct-alpha", "--reviewer-2-account", "acct-beta",
                "--reviewer-1-prompt-file", str(p1), "--reviewer-1-reply-file", str(r1),
                "--reviewer-2-prompt-file", str(p2), "--reviewer-2-reply-file", str(r2),
                "--session-db", str(db_path), "--json",
            ], env_extra=env_real)
            self.assertNotEqual(res_no_prov.returncode, 0)
            self.assertIn("not a valid UUID", res_no_prov.stderr)

            # Verify local provider session verifier directly catches a payload missing review_provider
            broken_payload = dict(out_a["payload"])
            broken_payload.pop("review_provider", None)
            broken_comment = cli_mod.render_submit_comment(
                broken_payload, "oahcom/AiMemoryBrainArchitecture", 4890, 65536, ev_mod.render_review_evidence_marker,
            )
            local_sv = cli_mod._make_local_provider_session_verifier(ev_mod, expected_providers=("gemini", "gemini"))
            ok_broken, err_broken = ev_mod.verify_review_evidence(
                [broken_comment], sha, session_verifier=local_sv,
                pr_number=4890, repo="oahcom/AiMemoryBrainArchitecture", min_schema_version=2,
            )
            self.assertFalse(ok_broken)
            self.assertIn("provider mismatch", err_broken)

            local_sv_any = cli_mod._make_local_provider_session_verifier(ev_mod)
            ok_broken_any, err_broken_any = ev_mod.verify_review_evidence(
                [broken_comment], sha, session_verifier=local_sv_any,
                pr_number=4890, repo="oahcom/AiMemoryBrainArchitecture", min_schema_version=2,
            )
            self.assertFalse(ok_broken_any)
            self.assertIn("not a valid UUID", err_broken_any)

            # (d) Canonicalization / invalid session ID rejection (gemini: colon prefix & nil UUID)
            for bad_r1, expected_msg in (
                ("gemini:colon-r1-4890", "gemini:"),
                ("00000000-0000-0000-0000-000000000000", "nil UUID"),
                ("gemini-bad$id-4890", "neither a valid UUID nor a valid gemini reviewer ID"),
            ):
                res_pc = self._run_cli([
                    "prompt-check", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4890",
                    "--repo-dir", str(repo_dir), "--pr-body-file", str(pr_body), "--prompt-file", str(p1),
                    "--worker-session", "gemini-worker-4890d",
                    "--reviewer-1", bad_r1, "--reviewer-2", "gemini-r2-4890d",
                    "--reviewer-1-provider", "gemini", "--reviewer-2-provider", "gemini", "--json",
                ], env_extra=env_real)
                self.assertNotEqual(res_pc.returncode, 0, f"prompt-check must reject {bad_r1!r}")
                self.assertIn(expected_msg, res_pc.stdout)

                res_sb = self._run_cli([
                    "submit", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4890",
                    "--repo-dir", str(repo_dir), "--pr-body-file", str(pr_body),
                    "--worker-session", "gemini-worker-4890d",
                    "--reviewer-1", bad_r1, "--reviewer-2", "gemini-r2-4890d",
                    "--reviewer-1-account", "acct-alpha", "--reviewer-2-account", "acct-beta",
                    "--reviewer-1-provider", "gemini", "--reviewer-2-provider", "gemini",
                    "--reviewer-1-prompt-file", str(p1), "--reviewer-1-reply-file", str(r1),
                    "--reviewer-2-prompt-file", str(p2), "--reviewer-2-reply-file", str(r2),
                    "--session-db", str(db_path), "--json",
                ], env_extra=env_real)
                self.assertNotEqual(res_sb.returncode, 0, f"submit must reject {bad_r1!r}")
                self.assertIn(expected_msg, res_sb.stderr)

            # Ensure broken prior comment without review_provider is NOT matched as idempotent
            self.assertIsNone(
                cli_mod._find_existing_valid_evidence_url(
                    [{"body": broken_comment, "url": "https://example.invalid/1"}],
                    sha, 4890, "oahcom/AiMemoryBrainArchitecture", out_a["payload"],
                )
            )

            # (e) Legacy marker compatibility/rejection contract for missing per-slot provider fields.
            # #4900/#4904/#4906 legacy markers with only review_provider=gemini inherit it for both slots.
            self.assertNotIn("reviewer_1_provider", out_a["payload"])
            self.assertNotIn("reviewer_2_provider", out_a["payload"])
            ok_legacy_global, err_legacy_global = ev_mod.verify_review_evidence(
                [out_a["comment_body"]], sha,
                session_verifier=cli_mod._make_local_provider_session_verifier(ev_mod, expected_providers=("gemini", "gemini")),
                pr_number=4890, repo="oahcom/AiMemoryBrainArchitecture", min_schema_version=2,
            )
            self.assertTrue(ok_legacy_global, err_legacy_global)
            self.assertEqual(
                cli_mod._find_existing_valid_evidence_url(
                    [{"body": out_a["comment_body"], "url": "https://example.invalid/legacy-global"}],
                    sha, 4890, "oahcom/AiMemoryBrainArchitecture", out_a["payload"],
                ),
                "https://example.invalid/legacy-global",
            )
            legacy_expected = cli_mod.build_submit_payload(
                schema_version=2, head_sha=sha, worker_session="gemini-worker-4890e",
                reviewer_1="gemini-r1-4890e", reviewer_2="gemini-r2-4890e",
                acc1="acct-alpha", acc2="acct-beta", pr_body=pr_body_text,
                p1_text=p1.read_text(encoding="utf-8"), r1_text=r1.read_text(encoding="utf-8"),
                p2_text=p2.read_text(encoding="utf-8"), r2_text=r2.read_text(encoding="utf-8"),
                norm_p="chatgpt", p1="gemini", p2="gemini", g1=True, g2=True, all_comb=[],
                is_gemini_fn=ev_mod.is_gemini_review_provider, sha256_fn=ev_mod.sha256_text,
            )
            self.assertEqual(legacy_expected.get("review_provider"), "gemini")
            self.assertNotIn("reviewer_1_provider", legacy_expected)
            self.assertNotIn("reviewer_2_provider", legacy_expected)
            legacy_missing_payload = dict(legacy_expected)
            legacy_missing_payload.pop("review_provider")
            legacy_missing_comment = cli_mod.render_submit_comment(
                legacy_missing_payload, "oahcom/AiMemoryBrainArchitecture", 4890, 65536, ev_mod.render_review_evidence_marker,
            )
            ok_legacy_missing, err_legacy_missing = ev_mod.verify_review_evidence(
                [legacy_missing_comment], sha, session_verifier=cli_mod._make_local_provider_session_verifier(ev_mod),
                pr_number=4890, repo="oahcom/AiMemoryBrainArchitecture", min_schema_version=2,
            )
            self.assertFalse(ok_legacy_missing)
            self.assertIn("not a valid UUID", err_legacy_missing)
            ok_legacy_missing_expected, err_legacy_missing_expected = ev_mod.verify_review_evidence(
                [legacy_missing_comment], sha,
                session_verifier=cli_mod._make_local_provider_session_verifier(ev_mod, expected_providers=("gemini", "gemini")),
                pr_number=4890, repo="oahcom/AiMemoryBrainArchitecture", min_schema_version=2,
            )
            self.assertFalse(ok_legacy_missing_expected)
            self.assertIn("provider mismatch", err_legacy_missing_expected)
            self.assertIsNone(
                cli_mod._find_existing_valid_evidence_url(
                    [{"body": legacy_missing_comment, "url": "https://example.invalid/legacy-missing"}],
                    sha, 4890, "oahcom/AiMemoryBrainArchitecture", legacy_expected,
                )
            )
            # Re-running submit with per-slot gemini flags posts a corrected marker (not silent skip/manual repost).
            state_before_repost = json.loads(state_file.read_text(encoding="utf-8"))
            state_before_repost["comments"].append(
                {"body": legacy_missing_comment, "url": "https://example.invalid/legacy-missing"}
            )
            state_file.write_text(json.dumps(state_before_repost), encoding="utf-8")
            comment_count_before_repost = len(state_before_repost["comments"])
            res_legacy_repost = self._run_cli([
                "submit", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4890",
                "--repo-dir", str(repo_dir), "--pr-body-file", str(pr_body),
                "--worker-session", "gemini-worker-4890e",
                "--reviewer-1", "gemini-r1-4890e", "--reviewer-2", "gemini-r2-4890e",
                "--reviewer-1-account", "acct-alpha", "--reviewer-2-account", "acct-beta",
                "--reviewer-1-provider", "gemini", "--reviewer-2-provider", "gemini",
                "--reviewer-1-prompt-file", str(p1), "--reviewer-1-reply-file", str(r1),
                "--reviewer-2-prompt-file", str(p2), "--reviewer-2-reply-file", str(r2),
                "--session-db", str(db_path), "--apply", "--json",
            ], env_extra=env_real)
            self.assertEqual(res_legacy_repost.returncode, 0, res_legacy_repost.stderr + res_legacy_repost.stdout)
            out_legacy_repost = json.loads(res_legacy_repost.stdout)
            self.assertFalse(out_legacy_repost["comment_skipped_idempotent"])
            self.assertEqual(out_legacy_repost["payload"].get("review_provider"), "gemini")
            state_after_repost = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertEqual(len(state_after_repost["comments"]), comment_count_before_repost + 1)
            self.assertIn("AIMBA_REVIEW_EVIDENCE", state_after_repost["comments"][-1]["body"])

            # A legacy global-only marker is accepted and matched idempotently (no duplicate post).
            compat_expected = cli_mod.build_submit_payload(
                schema_version=2, head_sha=sha, worker_session="gemini-worker-4890f",
                reviewer_1="gemini-r1-4890f", reviewer_2="gemini-r2-4890f",
                acc1="acct-alpha", acc2="acct-beta", pr_body=pr_body_text,
                p1_text=p1.read_text(encoding="utf-8"), r1_text=r1.read_text(encoding="utf-8"),
                p2_text=p2.read_text(encoding="utf-8"), r2_text=r2.read_text(encoding="utf-8"),
                norm_p="chatgpt", p1="gemini", p2="gemini", g1=True, g2=True, all_comb=[],
                is_gemini_fn=ev_mod.is_gemini_review_provider, sha256_fn=ev_mod.sha256_text,
            )
            compat_comment = cli_mod.render_submit_comment(
                compat_expected, "oahcom/AiMemoryBrainArchitecture", 4890, 65536, ev_mod.render_review_evidence_marker,
            )
            state_before_compat = json.loads(state_file.read_text(encoding="utf-8"))
            state_before_compat["comments"].append(
                {"body": compat_comment, "url": "https://example.invalid/legacy-global-compat"}
            )
            state_file.write_text(json.dumps(state_before_compat), encoding="utf-8")
            comment_count_before_compat = len(state_before_compat["comments"])
            res_legacy_compat = self._run_cli([
                "submit", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4890",
                "--repo-dir", str(repo_dir), "--pr-body-file", str(pr_body),
                "--worker-session", "gemini-worker-4890f",
                "--reviewer-1", "gemini-r1-4890f", "--reviewer-2", "gemini-r2-4890f",
                "--reviewer-1-account", "acct-alpha", "--reviewer-2-account", "acct-beta",
                "--reviewer-1-provider", "gemini", "--reviewer-2-provider", "gemini",
                "--reviewer-1-prompt-file", str(p1), "--reviewer-1-reply-file", str(r1),
                "--reviewer-2-prompt-file", str(p2), "--reviewer-2-reply-file", str(r2),
                "--session-db", str(db_path), "--apply", "--json",
            ], env_extra=env_real)
            self.assertEqual(res_legacy_compat.returncode, 0, res_legacy_compat.stderr + res_legacy_compat.stdout)
            out_legacy_compat = json.loads(res_legacy_compat.stdout)
            self.assertTrue(out_legacy_compat["comment_skipped_idempotent"])
            self.assertEqual(
                out_legacy_compat["comment_url"], "https://example.invalid/legacy-global-compat",
            )
            state_after_compat = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertEqual(len(state_after_compat["comments"]), comment_count_before_compat)

    def test_somcp_heterogeneous_gemini_and_prompt_check_without_worker_session(self) -> None:
        import release_train_evidence as ev_mod
        import release_train_evidence_cli as cli_mod

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo_dir = root / "repo"
            repo_dir.mkdir()
            sha = _init_git_repo(repo_dir, "fix(ci): so-mcp and prompt-check reviewer guards (#4891)\n")
            pr_body = root / "pr_body.md"
            pr_body.write_text("Verified so-mcp provider and prompt-check reviewer validation.\n", encoding="utf-8")
            p1, p2 = root / "p1.txt", root / "p2.txt"
            r1, r2 = root / "r1.txt", root / "r2.txt"
            p1.write_text(f"Independent review 1 of PR #4891 in oahcom/AiMemoryBrainArchitecture at {sha}.", encoding="utf-8")
            p2.write_text(f"Independent review 2 of PR #4891 in oahcom/AiMemoryBrainArchitecture at {sha}.", encoding="utf-8")
            r1.write_text("Reviewer 1 verified all invariants cleanly.\nFINAL_VERDICT: APPROVE\n", encoding="utf-8")
            r2.write_text("Reviewer 2 verified all invariants independently.\nFINAL_VERDICT: APPROVE\n", encoding="utf-8")

            _, db_path = _create_hmac_key_and_db(root)
            somcp_r1 = "aaaaaaaa-1111-4222-8333-444444444441"
            somcp_r2 = "bbbbbbbb-1111-4222-8333-444444444442"
            con = sqlite3.connect(str(db_path))
            try:
                for sid, p_file, r_file in ((somcp_r1, p1, r1), (somcp_r2, p2, r2)):
                    con.execute(
                        "INSERT INTO chatgpt_jobs (conversation_id, operation, status, arguments_json, result_json) VALUES (?, ?, ?, ?, ?)",
                        (sid, "session.create", "succeeded", "{}", "{}"),
                    )
                    con.execute(
                        "INSERT INTO chatgpt_jobs (conversation_id, operation, status, arguments_json, result_json) VALUES (?, ?, ?, ?, ?)",
                        (
                            sid,
                            "session.send",
                            "succeeded",
                            json.dumps({"prompt": p_file.read_text(encoding="utf-8")}),
                            json.dumps({
                                "reply_state": "captured",
                                "receipt_durable": True,
                                "reply_sha256": ev_mod.sha256_text(r_file.read_text(encoding="utf-8")),
                            }),
                        ),
                    )
                con.commit()
            finally:
                con.close()

            # 1. so-mcp provider via global --review-provider and via dual-slot --reviewer-{1,2}-provider
            for extra_flags in (
                ["--review-provider", "so-mcp"],
                ["--reviewer-1-provider", "so-mcp", "--reviewer-2-provider", "so-mcp"],
            ):
                res_somcp = self._run_cli([
                    "submit", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4891",
                    "--repo-dir", str(repo_dir), "--pr-body-file", str(pr_body),
                    "--worker-session", "gemini-worker-4891",
                    "--reviewer-1", somcp_r1, "--reviewer-2", somcp_r2,
                    "--reviewer-1-account", "acct-alpha", "--reviewer-2-account", "acct-beta",
                    *extra_flags,
                    "--reviewer-1-prompt-file", str(p1), "--reviewer-1-reply-file", str(r1),
                    "--reviewer-2-prompt-file", str(p2), "--reviewer-2-reply-file", str(r2),
                    "--session-db", str(db_path), "--json",
                ])
                self.assertEqual(res_somcp.returncode, 0, res_somcp.stderr + res_somcp.stdout)
                out_somcp = json.loads(res_somcp.stdout)
                self.assertEqual(out_somcp["payload"].get("review_provider"), "so-mcp")
                self.assertNotIn("reviewer_1_provider", out_somcp["payload"])
                self.assertNotIn("reviewer_2_provider", out_somcp["payload"])
                ok_somcp, err_somcp = ev_mod.verify_review_evidence(
                    [out_somcp["comment_body"]], sha,
                    session_verifier=cli_mod._make_local_provider_session_verifier(ev_mod, expected_providers=("so-mcp", "so-mcp")),
                    pr_number=4891, repo="oahcom/AiMemoryBrainArchitecture", min_schema_version=2,
                )
                self.assertTrue(ok_somcp, err_somcp)

            # 2. Heterogeneous dual Gemini: gemini + gemini-subagent
            res_hetero = self._run_cli([
                "submit", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4891",
                "--repo-dir", str(repo_dir), "--pr-body-file", str(pr_body),
                "--worker-session", "gemini-worker-4891b",
                "--reviewer-1", "gemini-r1-4891b", "--reviewer-2", "gemini-r2-4891b",
                "--reviewer-1-account", "acct-alpha", "--reviewer-2-account", "acct-beta",
                "--reviewer-1-provider", "gemini", "--reviewer-2-provider", "gemini-subagent",
                "--reviewer-1-prompt-file", str(p1), "--reviewer-1-reply-file", str(r1),
                "--reviewer-2-prompt-file", str(p2), "--reviewer-2-reply-file", str(r2),
                "--session-db", str(db_path), "--json",
            ])
            self.assertEqual(res_hetero.returncode, 0, res_hetero.stderr + res_hetero.stdout)
            out_hetero = json.loads(res_hetero.stdout)
            self.assertEqual(out_hetero["payload"].get("review_provider"), "gemini")
            self.assertEqual(out_hetero["payload"].get("reviewer_1_provider"), "gemini")
            self.assertEqual(out_hetero["payload"].get("reviewer_2_provider"), "gemini-subagent")
            ok_hetero, err_hetero = ev_mod.verify_review_evidence(
                [out_hetero["comment_body"]], sha,
                session_verifier=cli_mod._make_local_provider_session_verifier(ev_mod, expected_providers=("gemini", "gemini-subagent")),
                pr_number=4891, repo="oahcom/AiMemoryBrainArchitecture", min_schema_version=2,
            )
            self.assertTrue(ok_hetero, err_hetero)

            # 3. prompt-check without --worker-session still validates --reviewer-1 fail-closed
            res_bad_pc = self._run_cli([
                "prompt-check", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4891",
                "--repo-dir", str(repo_dir), "--pr-body-file", str(pr_body),
                "--reviewer-1", "gemini:bad", "--review-provider", "gemini", "--json",
            ])
            self.assertNotEqual(res_bad_pc.returncode, 0, res_bad_pc.stdout + res_bad_pc.stderr)
            out_bad_pc = json.loads(res_bad_pc.stdout)
            self.assertFalse(out_bad_pc["ok"])
            self.assertTrue(any("gemini:" in e and "SAFE_ID_RE" in e for e in out_bad_pc["errors"]), out_bad_pc)
            self.assertFalse(any("reviewer_2" in e for e in out_bad_pc["errors"]), out_bad_pc)

            res_ok_pc = self._run_cli([
                "prompt-check", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4891",
                "--repo-dir", str(repo_dir), "--pr-body-file", str(pr_body),
                "--reviewer-1", "gemini-r1-valid", "--review-provider", "gemini", "--json",
            ])
            self.assertEqual(res_ok_pc.returncode, 0, res_ok_pc.stdout + res_ok_pc.stderr)
            self.assertTrue(json.loads(res_ok_pc.stdout)["ok"])

    def test_prompt_check_partial_identity_validation_fail_closed_and_valid(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art_r2_partial_id_") as td:
            root = Path(td)
            repo_dir = root / "repo"
            repo_dir.mkdir()
            _init_git_repo(repo_dir, "fix(ci): partial prompt-check identity guards (#4892)\n")
            pr_body = root / "pr_body.md"
            pr_body.write_text("Clean PR body.\n", encoding="utf-8")
            base = [
                "prompt-check", "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4892",
                "--repo-dir", str(repo_dir), "--pr-body-file", str(pr_body), "--json",
            ]
            u1 = "11111111-2222-3333-4444-555555555555"
            u2 = "22222222-3333-4444-5555-666666666666"

            # 1. ChatGPT single-slot non-UUID reviewer without --worker-session must fail closed
            r_bad_uuid = self._run_cli([*base, "--review-provider", "chatgpt", "--reviewer-1", "not-a-uuid"])
            self.assertNotEqual(r_bad_uuid.returncode, 0, r_bad_uuid.stdout + r_bad_uuid.stderr)
            out_bad_uuid = json.loads(r_bad_uuid.stdout)
            self.assertFalse(out_bad_uuid["ok"])
            self.assertTrue(any("not a valid UUID" in e for e in out_bad_uuid["errors"]), out_bad_uuid)

            # 2. Duplicate --reviewer-1 == --reviewer-2 without --worker-session must fail closed
            r_dup_rev = self._run_cli([*base, "--review-provider", "chatgpt", "--reviewer-1", u1, "--reviewer-2", u1])
            self.assertNotEqual(r_dup_rev.returncode, 0, r_dup_rev.stdout + r_dup_rev.stderr)
            out_dup_rev = json.loads(r_dup_rev.stdout)
            self.assertFalse(out_dup_rev["ok"])
            self.assertTrue(any("distinct" in e for e in out_dup_rev["errors"]), out_dup_rev)

            # 3. Duplicate --worker-session == --reviewer-1 without --reviewer-2 must fail closed
            r_dup_wr = self._run_cli([
                *base, "--review-provider", "gemini",
                "--worker-session", "gemini-same-4892", "--reviewer-1", "gemini-same-4892",
            ])
            self.assertNotEqual(r_dup_wr.returncode, 0, r_dup_wr.stdout + r_dup_wr.stderr)
            out_dup_wr = json.loads(r_dup_wr.stdout)
            self.assertFalse(out_dup_wr["ok"])
            self.assertTrue(any("distinct" in e for e in out_dup_wr["errors"]), out_dup_wr)

            # 4. Empty or whitespace-only --reviewer-1 must fail closed
            for blank in ("", "   "):
                r_blank = self._run_cli([*base, "--review-provider", "gemini", "--reviewer-1", blank])
                self.assertNotEqual(r_blank.returncode, 0, r_blank.stdout + r_blank.stderr)
                out_blank = json.loads(r_blank.stdout)
                self.assertFalse(out_blank["ok"])
                self.assertTrue(any("must not be empty" in e for e in out_blank["errors"]), out_blank)

            # 5. Valid single-slot and dual-slot partial subsets continue to pass
            for valid_extra in (
                ["--review-provider", "chatgpt", "--reviewer-1", u1],
                ["--review-provider", "chatgpt", "--reviewer-1", u1, "--reviewer-2", u2],
                ["--review-provider", "gemini", "--worker-session", "gemini-w-4892", "--reviewer-1", "gemini-r1-4892"],
            ):
                r_ok = self._run_cli([*base, *valid_extra])
                self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
                self.assertTrue(json.loads(r_ok.stdout)["ok"])


if __name__ == "__main__":
    unittest.main()

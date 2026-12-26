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
                "11111111-2222-3333-4444-555555555555",  # bare UUID for non-ChatGPT worker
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

            for good_worker in ("gemini-flash-abc123", "opencode-run-abc123"):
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
        print(json.dumps({{"ok": True, "verified": req["review_id"]}}))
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


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Real-subprocess SIGTERM process-group/grandchild reaping & idempotent resume tests for evidence CLI (#488)."""
from __future__ import annotations

import json
import os
import signal
import sqlite3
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

from _sigterm_subprocess_test_helpers import (  # noqa: E402
    assert_pgid_dead,
    assert_pid_dead,
    kill_process_group_quietly,
    wait_for_json,
    write_script,
)


def _init_repo_and_inputs(root: Path) -> dict[str, Path | str]:
    repo_dir = root / "repo"
    repo_dir.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=str(repo_dir), check=True)
    subprocess.run(["git", "config", "user.name", "Test User"], cwd=str(repo_dir), check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(repo_dir), check=True)
    (repo_dir / "a.txt").write_text("x\n", encoding="utf-8")
    subprocess.run(["git", "add", "a.txt"], cwd=str(repo_dir), check=True)
    subprocess.run(["git", "commit", "-q", "-m", "feat: sigterm test (#4860)"], cwd=str(repo_dir), check=True)
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=str(repo_dir), text=True).strip()
    pr_body = root / "pr_body.md"
    pr_body.write_text("Clean PR body\n", encoding="utf-8")
    p1 = root / "p1.txt"
    p2 = root / "p2.txt"
    r1 = root / "r1.txt"
    r2 = root / "r2.txt"
    p1.write_text(f"Review 1 of PR #4860 in oahcom/AiMemoryBrainArchitecture at {sha}.", encoding="utf-8")
    p2.write_text(f"Review 2 of PR #4860 in oahcom/AiMemoryBrainArchitecture at {sha}.", encoding="utf-8")
    r1.write_text("Owner-Reject Isolation checked.\nFINAL_VERDICT: APPROVE\n", encoding="utf-8")
    r2.write_text("All checks passed cleanly.\nFINAL_VERDICT: APPROVE\n", encoding="utf-8")
    key_file = root / "hmac.key"
    key_file.write_text("sigterm-test-hmac-key-488\n", encoding="utf-8")
    key_file.chmod(0o600)
    db_path = root / "work-items.sqlite3"
    con = sqlite3.connect(str(db_path))
    con.execute("CREATE TABLE IF NOT EXISTS chatgpt_jobs (conversation_id TEXT, operation TEXT, status TEXT, arguments_json TEXT, result_json TEXT)")
    con.commit()
    con.close()
    return {
        "repo_dir": repo_dir, "sha": sha, "pr_body": pr_body,
        "p1": p1, "p2": p2, "r1": r1, "r2": r2, "key_file": key_file, "db_path": db_path,
    }


def _base_env(fake_bin: Path, key_file: Path, rcpt_cmd: Path) -> dict[str, str]:
    env = dict(os.environ)
    for k in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"):
        env.pop(k, None)
    env["PYTHONPATH"] = f"{REPO_ROOT}{os.pathsep}{CI_DIR}"
    env["PATH"] = f"{fake_bin}{os.pathsep}{env.get('PATH', '')}"
    env["AIMBA_GEMINI_RECEIPT_HMAC_KEY_FILE"] = str(key_file)
    env["AIMBA_EVIDENCE_CLI_RECEIPT_CMD"] = str(rcpt_cmd)
    env["AIMBA_EVIDENCE_CLI_USE_SUDO"] = "0"
    env["AIMBA_EVIDENCE_CLI_GH_MAX_RETRIES"] = "0"
    return env


class PublishReviewEvidenceSigtermRealTests(unittest.TestCase):
    def test_submit_sigterm_reaps_receipt_child_and_grandchild_process_group(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ctx = _init_repo_and_inputs(root)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            pid_file = root / "receipt_pids.json"
            write_script(
                fake_bin / "gh",
                f"""#!{sys.executable}
import json, sys
if sys.argv[1:2] == ["api"] and any("/comments" in a for a in sys.argv[1:]):
    print(json.dumps([[]]))
    sys.exit(0)
print(json.dumps({{"body": "Clean PR body\\n", "headRefOid": {str(ctx["sha"])!r}, "comments": [], "labels": []}}))
""",
                executable=True,
            )
            slow_rcpt = write_script(
                fake_bin / "svc-gemini-receipts",
                f"""#!{sys.executable}
import json, os, subprocess, sys, time
from pathlib import Path
grandchild = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
Path({str(pid_file)!r}).write_text(json.dumps({{
    "child_pid": os.getpid(),
    "child_pgid": os.getpgid(0),
    "grandchild_pid": grandchild.pid,
}}), encoding="utf-8")
time.sleep(60)
""",
                executable=True,
            )
            env = _base_env(fake_bin, Path(ctx["key_file"]), slow_rcpt)
            proc = subprocess.Popen(
                [
                    sys.executable, str(CLI_PATH), "submit",
                    "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4860",
                    "--repo-dir", str(ctx["repo_dir"]), "--pr-body-file", str(ctx["pr_body"]),
                    "--worker-session", "gemini-flash-sig1",
                    "--reviewer-1", "gemini-r1-sig1", "--reviewer-2", "gemini-r2-sig1",
                    "--reviewer-1-account", "acct-1", "--reviewer-2-account", "acct-2",
                    "--review-provider", "gemini",
                    "--reviewer-1-prompt-file", str(ctx["p1"]), "--reviewer-1-reply-file", str(ctx["r1"]),
                    "--reviewer-2-prompt-file", str(ctx["p2"]), "--reviewer-2-reply-file", str(ctx["r2"]),
                    "--session-db", str(ctx["db_path"]), "--apply", "--json",
                ],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
            try:
                pids = wait_for_json(pid_file, timeout=15.0)
                os.kill(proc.pid, signal.SIGTERM)
                rc = proc.wait(timeout=15.0)
                self.assertNotEqual(rc, 0)
                assert_pid_dead(int(pids["child_pid"]), timeout=8.0)
                assert_pid_dead(int(pids["grandchild_pid"]), timeout=8.0)
                assert_pgid_dead(int(pids["child_pgid"]), timeout=8.0)
            finally:
                kill_process_group_quietly(proc)

    def test_submit_sigterm_mid_apply_then_idempotent_resume_succeeds(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ctx = _init_repo_and_inputs(root)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            state_file = root / "gh_state.json"
            state_file.write_text(json.dumps({"comments": [], "labels": [], "block_edit_once": True}), encoding="utf-8")
            edit_pid_file = root / "edit_pids.json"
            write_script(
                fake_bin / "gh",
                f"""#!{sys.executable}
import json, os, subprocess, sys, time
from pathlib import Path
st_p = Path({str(state_file)!r})
st = json.loads(st_p.read_text(encoding="utf-8"))
args = sys.argv[1:]
if args[:2] == ["pr", "view"]:
    print(json.dumps({{"body": "Clean PR body\\n", "headRefOid": {str(ctx["sha"])!r}, "comments": st["comments"], "labels": st["labels"]}}))
elif args[:1] == ["api"] and any("/comments" in a for a in args):
    cs = st["comments"]
    pages = [cs[i:i + 100] for i in range(0, len(cs), 100)] or [[]]
    print(json.dumps(pages))
elif args[:2] == ["pr", "comment"]:
    body = sys.stdin.read()
    url = f"https://github.com/oahcom/AiMemoryBrainArchitecture/pull/4860#issuecomment-{{len(st['comments']) + 1}}"
    st["comments"].append({{"body": body, "url": url}})
    st_p.write_text(json.dumps(st), encoding="utf-8")
    print(url)
elif args[:2] == ["pr", "edit"]:
    if st.get("block_edit_once"):
        st["block_edit_once"] = False
        st_p.write_text(json.dumps(st), encoding="utf-8")
        gc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        Path({str(edit_pid_file)!r}).write_text(json.dumps({{
            "child_pid": os.getpid(), "child_pgid": os.getpgid(0), "grandchild_pid": gc.pid,
        }}), encoding="utf-8")
        time.sleep(60)
    st["labels"].append({{"name": "ready-for-release"}})
    st_p.write_text(json.dumps(st), encoding="utf-8")
    print("labeled")
else:
    sys.exit(2)
""",
                executable=True,
            )
            real_rcpt = write_script(
                fake_bin / "svc-gemini-receipts",
                f"""#!{sys.executable}
import json, sys, tempfile
from pathlib import Path
sys.path.insert(0, {str(CI_DIR)!r})
import release_train_receipt_ledger as gr
sub = sys.argv[1]
req = json.loads(sys.stdin.read())
if sub == "record-pr-review":
    with tempfile.TemporaryDirectory() as td:
        pf = Path(td) / "p.txt"; rf = Path(td) / "r.txt"
        pf.write_text(req["prompt"], encoding="utf-8")
        rf.write_text(req["reply"], encoding="utf-8")
        rc = gr.main([
            "record-pr-review", "--session-db", {str(ctx["db_path"])!r},
            "--review-id", req["review_id"], "--repo", req["repo"],
            "--pr", str(req["pr_number"]), "--head-sha", req["head_sha"],
            "--reviewer-slot", req["reviewer_slot"],
            "--prompt-file", str(pf), "--reply-file", str(rf),
        ])
        if rc != 0:
            sys.exit(rc)
elif sub == "verify":
    rec, reason = gr.verify_gemini_pr_review_receipt(
        db_path=Path({str(ctx["db_path"])!r}),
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
                executable=True,
            )
            env = _base_env(fake_bin, Path(ctx["key_file"]), real_rcpt)
            base_cmd = [
                sys.executable, str(CLI_PATH), "submit",
                "--repo", "oahcom/AiMemoryBrainArchitecture", "--pr", "4860",
                "--repo-dir", str(ctx["repo_dir"]), "--pr-body-file", str(ctx["pr_body"]),
                "--worker-session", "gemini-flash-sig2",
                "--reviewer-1", "gemini-r1-sig2", "--reviewer-2", "gemini-r2-sig2",
                "--reviewer-1-account", "acct-1", "--reviewer-2-account", "acct-2",
                "--review-provider", "gemini",
                "--reviewer-1-prompt-file", str(ctx["p1"]), "--reviewer-1-reply-file", str(ctx["r1"]),
                "--reviewer-2-prompt-file", str(ctx["p2"]), "--reviewer-2-reply-file", str(ctx["r2"]),
                "--session-db", str(ctx["db_path"]), "--apply", "--add-ready-label", "--json",
            ]
            proc = subprocess.Popen(base_cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
            try:
                pids = wait_for_json(edit_pid_file, timeout=15.0)
                os.kill(proc.pid, signal.SIGTERM)
                rc = proc.wait(timeout=15.0)
                self.assertNotEqual(rc, 0)
                assert_pid_dead(int(pids["child_pid"]), timeout=8.0)
                assert_pid_dead(int(pids["grandchild_pid"]), timeout=8.0)
                assert_pgid_dead(int(pids["child_pgid"]), timeout=8.0)
            finally:
                kill_process_group_quietly(proc)

            # Resume cleanly after SIGTERM: comment already posted -> idempotent skip, label added!
            res = subprocess.run([*base_cmd, "--skip-record-receipt"], env=env, capture_output=True, text=True, timeout=30, check=False)
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            out = json.loads(res.stdout)
            self.assertTrue(out["ok"])
            self.assertTrue(out["comment_skipped_idempotent"])
            self.assertTrue(out["label_added"])
            final_st = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertEqual(len(final_st["comments"]), 1)
            self.assertEqual(len(final_st["labels"]), 1)


if __name__ == "__main__":
    unittest.main()

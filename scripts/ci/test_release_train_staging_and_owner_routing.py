#!/usr/bin/env python3
"""Staging security and owner routing tests split from test_release_train.py (Part of #105)."""
from __future__ import annotations

import unittest

from scripts.ci.release_train import READY_LABEL


from scripts.ci._test_daily_batch_profile_helpers import patch_daily_batch_ff_profile

class ReleaseTrainStagingAndOwnerRoutingTests(unittest.TestCase):
    def setUp(self) -> None:
        super().setUp()
        self.enterContext(patch_daily_batch_ff_profile())

    def test_r15_p1_01_and_p2_01_staging_cannot_tamper_owners_or_eject_outside_prs(self) -> None:
        import hashlib, json, sqlite3, subprocess, tempfile
        from pathlib import Path
        from unittest import mock
        import scripts.ci.release_train as rt_mod
        from scripts.ci.release_train import CandidatePR, GitHubCLI, REQUIRED_CHECKS, run_release_train

        w_sid = "11111111-1111-4111-8111-111111111111"
        r1_sid = "22222222-2222-4222-8222-222222222222"
        r2_sid = "33333333-3333-4333-8333-333333333333"
        ob_sid = "44444444-4444-4444-8444-444444444444"
        oa_sid = "55555555-5555-4555-8555-555555555555"

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bare = root / "origin.git"
            work = root / "work"
            subprocess.run(["git", "init", "--bare", "-b", "main", str(bare)], check=True, capture_output=True)
            subprocess.run(["git", "clone", str(bare), str(work)], check=True, capture_output=True)
            subprocess.run(["git", "config", "user.name", "test"], cwd=work, check=True)
            subprocess.run(["git", "config", "user.email", "test@local"], cwd=work, check=True)

            cfg_dir = work / "scripts" / "ci" / "config"
            cfg_dir.mkdir(parents=True, exist_ok=True)
            (cfg_dir / "main-required-contexts.json").write_text(
                json.dumps({"inventories": [{"effective_until": None, "contexts": list(REQUIRED_CHECKS)}]}),
                encoding="utf-8",
            )
            (cfg_dir / "release-owners.json").write_text(
                json.dumps({
                    "chief_owner": "A",
                    "owners": {
                        "A": {"role": "Chief", "is_chief_owner": True, "prompt_path": "pA.md"},
                        "B": {"role": "Core", "path_prefixes": ["crates/"], "prompt_path": "pB.md"},
                    },
                }),
                encoding="utf-8",
            )
            (work / "pA.md").write_text("TRUSTED_MAIN_A", encoding="utf-8")
            (work / "pB.md").write_text("TRUSTED_MAIN_B", encoding="utf-8")
            (work / "crates").mkdir(parents=True, exist_ok=True)
            (work / "crates" / "lib.rs").write_text("// base\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=work, check=True)
            subprocess.run(["git", "commit", "-m", "base"], cwd=work, check=True, capture_output=True)
            subprocess.run(["git", "push", "origin", "main"], cwd=work, check=True, capture_output=True)

            # Candidate PR #202 tries to gut release-owners.json AND tamper pA.md/pB.md while touching crates/lib.rs
            subprocess.run(["git", "checkout", "-b", "pr-202-evil"], cwd=work, check=True, capture_output=True)
            (cfg_dir / "release-owners.json").write_text(
                json.dumps({"chief_owner": "A", "owners": {"A": {"role": "Chief", "is_chief_owner": True, "prompt_path": "pA.md"}, "B": {"role": "Core", "path_prefixes": [], "prompt_path": "pB.md"}}}),
                encoding="utf-8",
            )
            (work / "pA.md").write_text("EVIL_PR_A", encoding="utf-8")
            (work / "pB.md").write_text("EVIL_PR_B", encoding="utf-8")
            (work / "crates" / "lib.rs").write_text("// base\n// pr202\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=work, check=True)
            subprocess.run(["git", "commit", "-m", "pr 202"], cwd=work, check=True, capture_output=True)
            pr_sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=work, check=True, text=True, capture_output=True).stdout.strip()
            subprocess.run(["git", "push", "origin", "HEAD:refs/pull/202/head"], cwd=work, check=True, capture_output=True)

            r1_txt = "R1 ok\nVerdict: APPROVE\n"
            r2_txt = "R2 ok\nVerdict: APPROVE\n"
            r1_f = root / "r1.md"; r1_f.write_text(r1_txt, encoding="utf-8")
            r2_f = root / "r2.md"; r2_f.write_text(r2_txt, encoding="utf-8")
            h_r1 = hashlib.sha256(r1_txt.encode("utf-8")).hexdigest()
            h_r2 = hashlib.sha256(r2_txt.encode("utf-8")).hexdigest()
            p202_txt = f"Audit oahcom/AiMemoryBrainArchitecture oahcom/test PR #202 {pr_sha}"
            h_p202 = hashlib.sha256(p202_txt.encode("utf-8")).hexdigest()
            db = root / "w.sqlite3"
            con = sqlite3.connect(str(db))
            con.execute("CREATE TABLE chatgpt_jobs (conversation_id TEXT, operation TEXT, status TEXT, arguments_json TEXT, result_json TEXT)")
            con.execute("INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', '{}', '{}')", (w_sid,))
            for sid, ap, txt in ((r1_sid, str(r1_f), r1_txt), (r2_sid, str(r2_f), r2_txt)):
                con.execute("INSERT INTO chatgpt_jobs VALUES (?, 'session.create', 'succeeded', '{}', '{}')", (sid,))
                con.execute(
                    "INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', ?, ?)",
                    (sid, json.dumps({"prompt": p202_txt}), json.dumps({"reply_state": "captured", "receipt_durable": True, "reply_sha256": hashlib.sha256(txt.encode()).hexdigest(), "archive_path": ap})),
                )
            con.commit()
            con.close()

            today_branch = "release/2026-12-04"
            subprocess.run(["git", "update-ref", f"refs/heads/{today_branch}", "refs/heads/main"], cwd=bare, check=True)
            cand_pr = CandidatePR(
                number=202,
                title="feat: tamper owners",
                head_sha=pr_sha,
                created_at="2026-12-04T01:00:00Z",
                is_draft=False,
                labels=[READY_LABEL],
                checks={c: "success" for c in REQUIRED_CHECKS},
                comments=[
                    "<!-- AIMBA_REVIEW_EVIDENCE: "
                    + json.dumps({
                        "head_sha": pr_sha,
                        "worker_session": w_sid,
                        "reviewer_1": r1_sid,
                        "reviewer_2": r2_sid,
                        "verdict": "APPROVE_2X",
                        "reviewer_1_prompt_sha256": h_p202,
                        "reviewer_2_prompt_sha256": h_p202,
                        "reviewer_1_reply_sha256": h_r1,
                        "reviewer_2_reply_sha256": h_r2,
                        "reviewer_1_reply": r1_txt,
                        "reviewer_2_reply": r2_txt,
                    })
                    + " -->"
                ],
                base_branch=today_branch,
                closing_issues=[9202],
            )

            seen_prompts: list[str] = []
            ejected_calls: list[int] = []
            real_run = GitHubCLI._run

            def fake_git_remote(self_gh, subargs, **kwargs):
                rewritten = [str(bare) if str(a).startswith("https://github.com/") else a for a in subargs]
                return real_run(self_gh, ["git", *rewritten], **kwargs)

            def fake_dispatch(eval_argv, prompt, *, require_session_id=True):
                seen_prompts.append(prompt)
                # Owner B rejects citing out-of-set PR #99999 -> must NOT eject #99999 or loop
                sid = ob_sid if "你是 Owner B" in prompt else oa_sid
                oid = "B" if "你是 Owner B" in prompt else "A"
                sha_m = next(line.split("`")[1] for line in prompt.splitlines() if "候选 HEAD SHA" in line)
                return (
                    f"AIMBA_RELEASE_APPROVAL:\nowner: {oid}\nrelease_sha: {sha_m}\n"
                    f"session_id: {sid}\nverdict: REJECT\nrejected_prs: 99999\nsummary: out-of-set\n",
                    sid,
                )

            with mock.patch.object(GitHubCLI, "_git_remote", fake_git_remote), \
                 mock.patch.object(rt_mod, "daily_release_branches", return_value=(today_branch, "release/2026-12-05")), \
                 mock.patch.object(rt_mod, "retarget_rollover_open_prs", return_value={"status": "skipped"}), \
                 mock.patch.object(GitHubCLI, "verify_issue_exists", create=True, return_value=(True, "ok")), \
                 mock.patch.object(GitHubCLI, "list_ready_prs", return_value=[cand_pr]), \
                 mock.patch.object(GitHubCLI, "branch_exists", side_effect=lambda br: br == today_branch), \
                 mock.patch.object(GitHubCLI, "set_branch_lock", return_value=None), \
                 mock.patch.object(GitHubCLI, "reconcile_main_protection", return_value=None), \
                 mock.patch.object(GitHubCLI, "ensure_branch", return_value=None), \
                 mock.patch.object(GitHubCLI, "reconcile_integration_release_protection", return_value=None), \
                 mock.patch.object(GitHubCLI, "eject_pr", side_effect=lambda num, rsn: ejected_calls.append(num)), \
                 mock.patch.object(GitHubCLI, "get_check_runs", return_value=[{"name": c, "status": "completed", "conclusion": "success", "app": {"id": 15368}} for c in REQUIRED_CHECKS]), \
                 mock.patch.object(rt_mod, "_verify_baseline_digest", return_value=0), \
                 mock.patch("scripts.ci.owner_gate_state.dispatch_chatgpt_owner_eval_with_session", side_effect=fake_dispatch):
                res = run_release_train(
                    "oahcom/AiMemoryBrainArchitecture",
                    dry_run=False,
                    lock_file=str(root / "train.lock"),
                    require_review_evidence=True,
                    chatgpt_eval_cmd="/bin/true",
                    session_db=str(db),
                )

            self.assertFalse(res["promoted"])
            # Owner B MUST still be triggered from main_sha's release-owners.json, and prompt MUST come from main_sha
            self.assertEqual(res["impacted_module_owners"], ["B"])
            self.assertEqual(len(seen_prompts), 1)
            self.assertIn("TRUSTED_MAIN_B", seen_prompts[0])
            self.assertNotIn("EVIL_PR_B", seen_prompts[0])
            # Out-of-set PR #99999 MUST NOT be ejected
            self.assertEqual(ejected_calls, [])

    def test_r17_p1_01_non_ascii_paths_unquoted_for_owner_routing(self) -> None:
        import subprocess, tempfile
        from pathlib import Path
        from scripts.ci.owner_scope_roster import resolve_impacted_owners

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            subprocess.run(["git", "init", "-b", "main", str(repo)], check=True, capture_output=True)
            subprocess.run(["git", "config", "user.name", "t"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "t@local"], cwd=repo, check=True)
            (repo / "README.md").write_text("base\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-m", "base"], cwd=repo, check=True, capture_output=True)
            base_sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

            (repo / ".github" / "workflows").mkdir(parents=True, exist_ok=True)
            (repo / ".github" / "workflows" / "测试.yml").write_text("name: test\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-m", "utf8 path"], cwd=repo, check=True, capture_output=True)
            head_sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

            # Without -c core.quotePath=false, git quotes the path and breaks prefix matching; with -c core.quotePath=false -z, it matches ".github/".
            raw = subprocess.check_output(
                ["git", "-c", "core.quotePath=false", "diff", "--name-only", "-z", f"{base_sha}..{head_sha}"],
                cwd=repo,
                text=True,
            )
            changed = [p for p in raw.split("\x00") if p]
            self.assertEqual(changed, [".github/workflows/测试.yml"])
            cfg = {"chief_owner": "A", "owners": {"A": {"role": "Chief", "is_chief_owner": True}, "I": {"role": "Security", "path_prefixes": [".github/"]}}}
            owners, chief = resolve_impacted_owners(changed, cfg)
            self.assertEqual(owners, ["I"])
            self.assertEqual(chief, "A")


if __name__ == "__main__":
    unittest.main()

"""Unit tests for Issue #324 Part 2: atomic pair bundling + automated convergence runner."""
from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import List, Sequence, Tuple

from scripts.ci._release_train_integration_helpers import parse_retroactive_attestation_commits
from scripts.ci.release_train_convergence import (
    BlockingAncestor,
    ConvergenceDecision,
    bundle_attested_convergence_pairs,
)
from scripts.ci.release_train_convergence_runner import (
    build_convergence_prompt,
    call_convergence_ai_cmd,
    execute_convergence_action,
    parse_ai_convergence_decision,
    run_transient_convergence_hook,
)
from scripts.ci.release_train_selection import _initialize_and_top_up_staging_branch
from scripts.ci.release_train_turbo import CycleOutcome, TurboSupervisor, WorkIdentity


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, check=True)
    return proc.stdout.strip()


class _TestRepo:
    def __init__(self, root: Path) -> None:
        self.root = root
        _git(root, "init", "-q")
        _git(root, "config", "user.name", "test")
        _git(root, "config", "user.email", "test@example.com")
        self.commit("base.txt", "line1\n", "chore: base")

    def commit(self, rel: str, content: str, msg: str) -> str:
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        _git(self.root, "add", rel)
        _git(self.root, "commit", "-q", "-m", msg)
        return _git(self.root, "rev-parse", "HEAD")


class ConvergenceRunnerTests(unittest.TestCase):
    def test_01_bundle_attested_convergence_pairs_pulls_tail_and_defers_orphan(self) -> None:
        a = {"pr_number": 101, "attested_by_pr": 105}
        orphan = {"pr_number": 102, "attested_by_pr": 999}
        normal = {"pr_number": 103}
        b_tail = {"pr_number": 105}
        kept, deferred = bundle_attested_convergence_pairs([a, orphan, normal], extra_verified=[b_tail])
        self.assertEqual([x["pr_number"] for x in kept], [101, 103, 105])
        self.assertEqual([x["pr_number"] for x in deferred], [102])

    def test_02_parse_ai_convergence_decision_fail_closed(self) -> None:
        sha = "a" * 40
        ok = parse_ai_convergence_decision(
            '```json\n{"action": "revert", "reason": "superseded by #410"}\n```',
            target_sha=sha,
            target_pr=301,
        )
        self.assertEqual(ok.action, "revert")
        self.assertEqual(ok.attested_commits, (sha,))
        bad = parse_ai_convergence_decision("not json at all", target_sha=sha, target_pr=301)
        self.assertEqual(bad.action, "escalate")
        self.assertIn("parse_failed", bad.reason)

    def test_03_execute_clean_revert_creates_pr_with_valid_attestation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _TestRepo(root)
            sha_a = repo.commit("bad.txt", "dirty\n", "feat: dirty (#501)")
            base_sha = repo.commit("other.txt", "good\n", "feat: good (#502)")
            created: List[Tuple[str, str, str, str, str]] = []
            dec = ConvergenceDecision("revert", sha_a, 501, "issue closed by #510", (sha_a,))
            res = execute_convergence_action(
                dec,
                repo="oahcom/AiMemoryBrainArchitecture",
                release_branch="release/2026-12-15",
                repo_dir=td,
                target_subject="feat: dirty (#501)",
                base_ref=base_sha,
                open_pr_fn=lambda r, rb, br, t, b: (created.append((r, rb, br, t, b)), "https://gh/pr/600")[1],
                state_path=root / "state.json",
            )
            self.assertEqual(res.status, "pr_created")
            self.assertFalse(res.conflict_resolved_by_ai)
            self.assertEqual(res.pr_url, "https://gh/pr/600")
            self.assertFalse((root / "bad.txt").exists())
            msg = _git(root, "show", "-s", "--format=%B", "HEAD")
            self.assertEqual(parse_retroactive_attestation_commits(msg), frozenset({sha_a}))

    def test_04_execute_conflicted_revert_calls_gemini_resolver(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _TestRepo(root)
            sha_a = repo.commit("shared.txt", "line1\nfrom_A\n", "feat: A (#601)")
            base_sha = repo.commit("shared.txt", "line1\nfrom_A\nfrom_downstream\n", "feat: downstream (#602)")

            def _gemini_resolve(rdir: str, _sha: str, files: Sequence[str]) -> Tuple[str, str]:
                self.assertEqual(list(files), ["shared.txt"])
                (Path(rdir) / "shared.txt").write_text("line1\nfrom_downstream\n", encoding="utf-8")
                subprocess.run(["git", "add", "shared.txt"], cwd=rdir, check=True)
                return "resolved", "stripped A while keeping downstream"

            dec = ConvergenceDecision("revert", sha_a, 601, "superseded", (sha_a,))
            res = execute_convergence_action(
                dec,
                repo="oahcom/AiMemoryBrainArchitecture",
                release_branch="release/2026-12-15",
                repo_dir=td,
                target_subject="feat: A (#601)",
                base_ref=base_sha,
                open_pr_fn=lambda *_a: "https://gh/pr/603",
                conflict_resolver_fn=_gemini_resolve,
                state_path=root / "state.json",
            )
            self.assertEqual(res.status, "pr_created")
            self.assertTrue(res.conflict_resolved_by_ai)
            self.assertEqual((root / "shared.txt").read_text(encoding="utf-8"), "line1\nfrom_downstream\n")

    def test_05_conflicted_revert_declined_aborts_and_escalates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _TestRepo(root)
            sha_a = repo.commit("shared.txt", "line1\nfrom_A\n", "feat: A (#701)")
            base_sha = repo.commit("shared.txt", "line1\nfrom_A\nfrom_downstream\n", "feat: downstream (#702)")
            escalated: List[Tuple[object, str, str]] = []
            dec = ConvergenceDecision("revert", sha_a, 701, "superseded", (sha_a,))
            res = execute_convergence_action(
                dec,
                repo="oahcom/AiMemoryBrainArchitecture",
                release_branch="release/2026-12-15",
                repo_dir=td,
                target_subject="feat: A (#701)",
                base_ref=base_sha,
                escalate_fn=lambda pr, s, r: escalated.append((pr, s, r)),
                conflict_resolver_fn=lambda *_a: ("cannot_revert_cleanly", "hard downstream semantic dep"),
                state_path=root / "state.json",
            )
            self.assertEqual(res.status, "escalated")
            self.assertEqual(len(escalated), 1)
            self.assertEqual(_git(root, "diff", "--name-only", "--diff-filter=U"), "")

    def test_06_execute_attest_and_attempt_cap_idempotency(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _TestRepo(root)
            sha_a = repo.commit("good.txt", "ok\n", "feat: good (#801)")
            dec = ConvergenceDecision("attest", sha_a, 801, "valid code needed downstream", (sha_a,))
            state_file = root / "state.json"
            res1 = execute_convergence_action(
                dec,
                repo="oahcom/AiMemoryBrainArchitecture",
                release_branch="release/2026-12-15",
                repo_dir=td,
                base_ref=sha_a,
                open_pr_fn=lambda *_a: "https://gh/pr/802",
                state_path=state_file,
                max_attempts=1,
            )
            self.assertEqual(res1.status, "pr_created")
            msg = _git(root, "show", "-s", "--format=%B", "HEAD")
            self.assertEqual(parse_retroactive_attestation_commits(msg), frozenset({sha_a}))
            # Second attempt blocked by max_attempts=1
            res2 = execute_convergence_action(
                dec,
                repo="oahcom/AiMemoryBrainArchitecture",
                release_branch="release/2026-12-15",
                repo_dir=td,
                base_ref=sha_a,
                state_path=state_file,
                max_attempts=1,
            )
            self.assertEqual(res2.status, "skipped_guardrail")
            self.assertIn("max_convergence_attempts_reached", res2.reason)

    def test_07_staging_init_defers_orphan_attested_commit_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            seen_verified: List[List[dict]] = []

            def fake_init_staging(staging_branch, main_sha, verified_integrated, run_git, **kwargs):
                seen_verified.append(list(verified_integrated))
                return main_sha, list(verified_integrated), []

            batch_state: dict = {}
            _initialize_and_top_up_staging_branch(
                gh=None,
                tmpdir=td,
                main_sha="0" * 40,
                today_branch="release/2026-12-15",
                staging_branch="release-staging/2026-12-15",
                integration_ref="origin/release/2026-12-15",
                cut_sha=None,
                partial_batch=False,
                raw_commit_shas=["a" * 40, "c" * 40],
                already_replayed_shas=set(),
                commit_shas_count=2,
                verified_integrated=[
                    {"pr_number": 3944, "attested_by_pr": 4201, "commit": {"sha": "a" * 40}},
                    {"pr_number": 4100, "commit": {"sha": "c" * 40}},
                ],
                unverified_integrated=[],
                isolated_unverified=[],
                effective_max=5,
                isolate_unverified=True,
                ejected=[],
                batch_state=batch_state,
                run_audit_fn=lambda shas: ([], []),
                initialize_staging_branch_fn=fake_init_staging,
                eject_replay_failures_fn=lambda *a, **kw: None,
            )
            self.assertEqual([item["pr_number"] for item in seen_verified[0]], [4100])
            self.assertTrue(batch_state["partial_batch"])
            self.assertEqual(batch_state["deferred_attested_commits"], ["a" * 40])

    def test_08_transient_convergence_hook_and_turbo_wiring(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _TestRepo(root)
            target = repo.commit("app.txt", "v1\n", "feat: add feature A (#3944)")
            ancestor = BlockingAncestor(
                sha=target,
                pr_number=3944,
                subject="feat: add feature A (#3944)",
                downstream_prs=(4120,),
                overlapping_files=("app.txt",),
                labels=("release-ejected",),
            )
            prompt = build_convergence_prompt(ancestor, release_branch="release/2026-12-15")
            self.assertIn("3944", prompt)
            self.assertIn("NEVER revert", prompt)
            self.assertEqual(call_convergence_ai_cmd(prompt, ai_cmd=[]), "")

            results = run_transient_convergence_hook(
                repo="oahcom/AiMemoryBrainArchitecture",
                release_branch="release/2026-12-15",
                repo_dir=td,
                blocking_ancestors=[ancestor],
                base_ref=target,
                ai_eval_fn=lambda _p: '{"action":"attest","reason":"valid ancestor needed downstream"}',
                open_pr_fn=lambda *_a: "https://github.com/oahcom/AiMemoryBrainArchitecture/pull/9999",
                state_path=root / "hook_state.json",
            )
            self.assertEqual(len(results), 1)
            self.assertEqual(results[0].status, "pr_created")
            self.assertEqual(results[0].action, "attest")

            hook_calls: List[str] = []
            ident = WorkIdentity(
                cst_date="2026-12-15",
                main_sha="1" * 40,
                today_branch="release/2026-12-15",
                today_branch_sha="2" * 40,
                eligible_prs=(4120,),
            )

            def _failing_hook(out: CycleOutcome, _id: WorkIdentity) -> None:
                hook_calls.append(out.blocker_kind)
                raise RuntimeError("boom")

            sup = TurboSupervisor(
                repo="oahcom/AiMemoryBrainArchitecture",
                release_train_cmd=["true"],
                lock_file=str(root / "rt.lock"),
                baseline_digest_path=root / "digest.md",
                fetch_work_identity_fn=lambda _d: ident,
                convergence_hook_fn=_failing_hook,
            )
            try:
                outcome = CycleOutcome(
                    exit_code=1,
                    summary={"status": "blocked", "promoted": False},
                    retry_class="blocked_transient",
                    blocker_kind="transient_replay_blocked",
                    retry_after_seconds=120,
                )
                action, delay = sup._decide_post_cycle(outcome, ident, post_tx=False)
                self.assertEqual(action, "backoff_transient:transient_replay_blocked")
                self.assertGreater(delay, 0.0)
                self.assertEqual(hook_calls, ["transient_replay_blocked"])
            finally:
                sup.close()


if __name__ == "__main__":
    unittest.main()

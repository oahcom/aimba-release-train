"""Regression tests ensuring daily_batch_ff release train only boards active release/YYYY-MM-DD PRs."""
from __future__ import annotations

from datetime import date, datetime
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from scripts.ci.release_train_github import GitHubCLI
from scripts.ci.release_train_selection import (
    CST,
    CandidatePR,
    READY_LABEL,
    REQUIRED_CHECKS,
    daily_release_branches,
    daily_release_tag,
    select_eligible_prs,
)
from scripts.ci.release_train_stages import (
    PreflightContext,
    TrainRunConfig,
    build_dry_run_result,
    stage_preflight_and_branch,
)


def _make_pr(num: int, *, base_branch: str, labels: list[str] | None = None) -> CandidatePR:
    return CandidatePR(
        number=num,
        title=f"PR #{num}",
        head_sha=f"{num:040x}",
        created_at="2026-12-19T01:00:00Z",
        is_draft=False,
        labels=labels if labels is not None else [READY_LABEL],
        checks={c: "success" for c in REQUIRED_CHECKS},
        comments=[],
        base_branch=base_branch,
        closing_issues=[9000 + num],
    )


class ReleaseTrainReleaseBranchOnlyTests(unittest.TestCase):
    def test_select_eligible_prs_rejects_main_and_hotfix_when_only_release_branch_allowed(self) -> None:
        today = "release/2026-12-19"
        pr_main = _make_pr(4335, base_branch="main", labels=[READY_LABEL, "allow-main-base"])
        pr_hotfix_main = _make_pr(4336, base_branch="main", labels=[READY_LABEL, "priority:p0-hotfix"])
        pr_other_release = _make_pr(4337, base_branch="release/2026-12-18", labels=[READY_LABEL])
        pr_today = _make_pr(4338, base_branch=today, labels=[READY_LABEL])

        elig, skipped = select_eligible_prs(
            [pr_main, pr_hotfix_main, pr_other_release, pr_today],
            require_review_evidence=False,
            require_linked_issue=False,
            trusted_hotfix_prs=frozenset({4336}),
            allowed_base_branches=(today,),
        )
        self.assertEqual([p.number for p in elig], [4338])
        skip_map = dict(skipped)
        self.assertIn(4335, skip_map)
        self.assertIn("disallowed base branch", skip_map[4335])
        self.assertIn(4336, skip_map)
        self.assertIn("disallowed base branch", skip_map[4336])
        self.assertIn(4337, skip_map)
        self.assertIn("disallowed base branch", skip_map[4337])

    def test_select_eligible_prs_rejects_all_when_no_active_release_branch(self) -> None:
        pr_main = _make_pr(4335, base_branch="main", labels=[READY_LABEL, "priority:p0-hotfix"])
        elig, skipped = select_eligible_prs(
            [pr_main],
            require_review_evidence=False,
            require_linked_issue=False,
            allowed_base_branches=(),
        )
        self.assertEqual(elig, [])
        self.assertEqual(len(skipped), 1)
        self.assertIn("no active release branch", skipped[0][1])

    def test_list_ready_prs_include_main_false_scans_only_today_release_branch(self) -> None:
        today = "release/2026-12-19"
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        seen_bases: list[str] = []

        def fake_run(args, **kwargs):
            if args[1:3] == ["pr", "list"]:
                seen_bases.append(args[args.index("--base") + 1])
                return json.dumps([
                    {"number": 4338, "title": "release pr", "headRefOid": "a" * 40, "baseRefName": today, "isDraft": False, "labels": []}
                ])
            return json.dumps({"headRefOid": "a" * 40, "statusCheckRollup": [], "comments": []})

        with mock.patch.object(gh, "_run", side_effect=fake_run):
            prs = gh.list_ready_prs(today_branch=today, include_main=False)

        self.assertEqual(seen_bases, [today])
        self.assertEqual([p.number for p in prs], [4338])

    def test_list_ready_prs_include_main_false_without_today_branch_returns_empty(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        with mock.patch.object(gh, "_run") as run_mock:
            prs = gh.list_ready_prs(today_branch=None, include_main=False)
        self.assertEqual(prs, [])
        run_mock.assert_not_called()

    def test_dry_run_scanned_bases_excludes_main(self) -> None:
        cfg = TrainRunConfig(
            repo="oahcom/AiMemoryBrainArchitecture",
            dry_run=True,
            lock_path=Path("/tmp/test.lock"),
            timeout_per_pr=30,
            batch_size=4,
            require_review_evidence=False,
            chatgpt_eval_cmd=None,
            approval_issue=None,
            session_db=None,
            effective_max_commits=30,
        )
        pf = PreflightContext(
            config=cfg,
            gh=None,
            branch_sel=SimpleNamespace(selection_status="today_branch", carryover_from=None),
            target_date=date(2026, 12, 19),
            target_now=datetime(2026, 12, 19, 12, 0),
            today_branch="release/2026-12-19",
            next_branch="release/2026-12-20",
            tag_base="v2026.12.19",
            today_branch_exists=True,
            sess_verifier=None,
            integration_sess_verifier=None,
            eligible=(),
            skipped=(),
        )
        out = build_dry_run_result(pf, rt=SimpleNamespace())
        self.assertEqual(out["scanned_bases"], ["release/2026-12-19"])

    def test_stage_preflight_and_branch_passes_include_main_false_and_filters_main_prs(self) -> None:
        today = "release/2026-12-19"
        nxt = "release/2026-12-20"
        pr_main = _make_pr(4335, base_branch="main", labels=[READY_LABEL, "allow-main-base"])
        pr_today = _make_pr(4338, base_branch=today, labels=[READY_LABEL])
        list_calls: list[dict[str, object]] = []

        class _FakeGH:
            def __init__(self, repo: str, dry_run: bool = False) -> None:
                self.repo = repo
                self.dry_run = dry_run

            def list_ready_prs(self, *, today_branch: str | None = None, include_main: bool = True):
                list_calls.append({"today_branch": today_branch, "include_main": include_main})
                return [pr_main, pr_today]

            def verify_issue_exists(self, _issue_number: int) -> tuple[bool, str]:
                return True, "ok"

        sel = SimpleNamespace(
            target_date=date(2026, 12, 19),
            today_branch=today,
            next_branch=nxt,
            today_branch_exists=True,
            selection_status="today_branch",
            carryover_from=None,
        )
        fake_rt = SimpleNamespace(
            GitHubCLI=_FakeGH,
            make_sqlite_session_verifier=lambda *_a, **_k: None,
            run_startup_preflight=lambda *_a, **_k: None,
            _verify_baseline_digest=lambda *_a, **_k: 0,
            _resolve_baseline_digest_path=lambda *_a, **_k: Path("/tmp/unused-digest.md"),
            resolve_target_release_branch=lambda *_a, **_k: sel,
            datetime=datetime,
            CST=CST,
            daily_release_branches=daily_release_branches,
            daily_release_tag=daily_release_tag,
            select_eligible_prs=select_eligible_prs,
            verify_review_evidence=lambda *_a, **_k: (True, "ok"),
        )
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "work-items.sqlite3"
            db.touch()
            cfg = TrainRunConfig(
                repo="oahcom/AiMemoryBrainArchitecture",
                dry_run=True,
                lock_path=Path(td) / "test.lock",
                timeout_per_pr=30,
                batch_size=4,
                require_review_evidence=False,
                chatgpt_eval_cmd=None,
                approval_issue=None,
                session_db=str(db),
                effective_max_commits=30,
            )
            pf, _ug = stage_preflight_and_branch(
                cfg,
                release_date=date(2026, 12, 19),
                train_status=SimpleNamespace(mark_running=lambda **_k: None),
                release_guard=None,
                rt=fake_rt,
            )
            out = build_dry_run_result(pf, rt=fake_rt)

        self.assertEqual(list_calls, [{"today_branch": today, "include_main": False}])
        self.assertEqual([p.number for p in pf.eligible], [4338])
        skip_map = dict(pf.skipped)
        self.assertIn(4335, skip_map)
        self.assertIn("disallowed base branch", skip_map[4335])
        self.assertEqual(out["scanned_bases"], [today])
        self.assertEqual([p["number"] for p in out["eligible_prs"]], [4338])


if __name__ == "__main__":
    unittest.main()

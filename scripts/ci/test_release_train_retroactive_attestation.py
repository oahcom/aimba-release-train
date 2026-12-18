"""Real-git E2E tests for Fail-Closed retroactive PR attestation and direct_base_ref bridge handling."""
from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest import mock

from scripts.ci import _release_train_integration_helpers as int_helpers
from scripts.ci import release_train as rt
from scripts.ci.release_train_integration import (
    audit_integrated_commits,
    fetch_release_branch,
    initialize_staging_branch,
    parse_retroactive_attestation_commits,
)
from scripts.ci.release_train_selection import (
    IntegrationAuditBlockedError,
    audit_and_replay_integration_branch,
)


def _attestation_block(shas: List[str], *, version: Any = 1, reason: Optional[str] = None) -> str:
    payload: Dict[str, Any] = {"version": version, "attested_commits": shas}
    if reason is not None:
        payload["reason"] = reason
    return f"<!-- aimba-retroactive-attestation: {json.dumps(payload)} -->"


class _RealGitRepo:
    def __init__(self, root: Path, today_branch: str = "release/2026-12-14") -> None:
        self.root = root
        self.bare = root / "origin.git"
        self.work = root / "work"
        self.today = today_branch
        subprocess.run(["git", "init", "--bare", str(self.bare)], check=True, capture_output=True)
        subprocess.run(["git", "init", "-b", "main", str(self.work)], check=True, capture_output=True)
        self.git("config", "user.name", "AIMBA Attestation Test")
        self.git("config", "user.email", "aimba-attest@example.invalid")
        self.main_sha = self.commit("base.txt", "base\n", "chore: base")
        self.git("remote", "add", "origin", str(self.bare))
        self.git("push", "origin", "main")

    def git(self, *args: str) -> str:
        proc = subprocess.run(["git", *args], cwd=self.work, text=True, capture_output=True)
        if proc.returncode != 0:
            raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr or proc.stdout}")
        return proc.stdout.strip()

    def commit(self, filename: str, content: str, message: str) -> str:
        target = self.work / filename
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        self.git("add", filename)
        self.git("commit", "-m", message)
        return self.git("rev-parse", "HEAD")

    def make_evil_merge_from_main(self, main_sha: str, extra_file: str, extra_content: str) -> str:
        self.git("merge", "--no-ff", "--no-commit", main_sha)
        target = self.work / extra_file
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(extra_content, encoding="utf-8")
        self.git("add", extra_file)
        self.git("commit", "-m", "merge main into release (with manual resolution)")
        sha = self.git("rev-parse", "HEAD")
        cc = self.git("show", "--cc", "--format=", sha)
        assert cc.strip(), "expected non-empty git show --cc for evil merge test setup"
        return sha

    def make_pr_meta(
        self,
        pr_num: int,
        sha: str,
        *,
        title: str = "feat: pr",
        body: str = "",
        base_branch: Optional[str] = None,
        state: str = "MERGED",
        merged_at: Optional[str] = "2026-12-14T01:00:00Z",
        labels: Optional[List[str]] = None,
        comments: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        return {
            "number": pr_num,
            "title": title,
            "body": body,
            "state": state,
            "mergedAt": merged_at,
            "baseRefName": base_branch or self.today,
            "headRefOid": sha,
            "mergeCommit": {"oid": sha},
            "createdAt": "2026-12-14T00:30:00Z",
            "labels": [{"name": lb} for lb in (labels or [])],
            "comments": comments or [],
            "statusCheckRollup": [{"name": "rt-gates", "conclusion": "SUCCESS"}],
            "closingIssuesReferences": [
                {"number": 9000 + pr_num, "repository": {"nameWithOwner": "oahcom/AiMemoryBrainArchitecture"}}
            ],
        }


class _LocalGH:
    def __init__(self, cwd: Path, pr_meta: Dict[int, Dict[str, Any]]) -> None:
        self.cwd = cwd
        self.pr_meta = pr_meta

    def _git_remote(self, args: List[str], *, cwd: Optional[str] = None, timeout: int = 120) -> str:
        proc = subprocess.run(["git", *args], cwd=cwd or str(self.cwd), text=True, capture_output=True, timeout=timeout)
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr or proc.stdout)
        return proc.stdout

    def _run(self, args: List[str], *, cwd: Optional[str] = None, **kwargs: Any) -> str:
        proc = subprocess.run(args, cwd=cwd or str(self.cwd), text=True, capture_output=True, **kwargs)
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr or proc.stdout)
        return proc.stdout

    def get_pr_metadata_for_integration_audit(self, pr_number: int) -> Optional[Dict[str, Any]]:
        return self.pr_meta.get(pr_number)

    def get_check_runs(self, _sha: str) -> List[Dict[str, Any]]:
        return []

    def verify_issue_exists(self, _issue_number: int) -> tuple[bool, str]:
        return (True, "ok")


class RetroactiveAttestationUnitAndGitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="aimba-retro-attest-")
        self.repo = _RealGitRepo(Path(self.temp.name))

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_parser_strict_fail_closed_rules(self) -> None:
        good_sha = "a" * 40
        self.assertEqual(
            parse_retroactive_attestation_commits(_attestation_block([good_sha], reason="audited")),
            frozenset({good_sha}),
        )
        # Reject short SHA, uppercase hex, bad version, unknown keys, empty list, fenced/inline code
        bad_bodies = [
            _attestation_block([good_sha[:12]]),
            _attestation_block([good_sha[:39]]),
            _attestation_block(["A" * 40]),
            _attestation_block(["g" * 40]),
            _attestation_block([f" {good_sha} "]),
            _attestation_block([]),
            _attestation_block([good_sha], version=2),
            _attestation_block([good_sha], version=True),
            _attestation_block([good_sha], reason="   "),
            f'<!-- aimba-retroactive-attestation: {{"version": 1, "attested_commits": ["{good_sha}"], "extra": 1}} -->',
            "<!-- aimba-retroactive-attestation: {not json} -->",
            f"```markdown\n{_attestation_block([good_sha])}\n```",
            f"Inline example `{_attestation_block([good_sha])}` only",
            # One valid + one malformed block -> Fail-Closed entire carrier
            f"{_attestation_block([good_sha])}\n{_attestation_block(['deadbeef'])}",
            f"{_attestation_block([good_sha])}\n<!-- aimba-retroactive-attestation: not-braces -->",
            f"{_attestation_block([good_sha])}\n<!-- aimba-retroactive-attestation: [1, 2] -->",
            f"{_attestation_block([good_sha])}\n<!-- aimba-retroactive-attestation: {{\"version\": 1",
            f"{_attestation_block([good_sha])}\naimba-retroactive-attestation: malformed",
            f'<!-- AIMBA-RETROACTIVE-ATTESTATION: {{"version": 1, "attested_commits": ["{good_sha}"]}} -->',
        ]
        for body in bad_bodies:
            with self.subTest(body=body):
                self.assertEqual(parse_retroactive_attestation_commits(body), frozenset())

    def test_evil_merge_without_attestation_remains_fail_closed(self) -> None:
        self.repo.git("checkout", "-b", self.repo.today)
        self.repo.commit("rel.txt", "rel\n", "feat: rel (#101)")
        self.repo.git("checkout", "main")
        main2 = self.repo.commit("main2.txt", "main2\n", "fix: main2")
        self.repo.git("checkout", self.repo.today)
        evil_sha = self.repo.make_evil_merge_from_main(main2, "sneaky.txt", "evil\n")

        verified, unverified = audit_integrated_commits(
            [{"sha": evil_sha, "subject": "merge main into release (with manual resolution)"}],
            lambda _n: None,
            lambda _m: (True, "ok"),
            repo_dir=str(self.repo.work),
            main_sha=main2,
            integration_branch=self.repo.today,
        )
        self.assertEqual(verified, [])
        self.assertEqual(len(unverified), 1)
        self.assertEqual(unverified[0]["commit"]["sha"], evil_sha)

    def test_valid_merged_dual_reviewed_attestation_pr_promotes_ancestors(self) -> None:
        self.repo.git("checkout", "-b", self.repo.today)
        direct_sha = self.repo.commit("ci.txt", "direct\n", "chore(ci): direct push without PR")
        self.repo.git("checkout", "main")
        main2 = self.repo.commit("main2.txt", "main2\n", "fix: main2")
        self.repo.git("checkout", self.repo.today)
        evil_sha = self.repo.make_evil_merge_from_main(main2, "resolved.txt", "conflict resolution\n")
        missing_ev_sha = self.repo.commit("ev.txt", "ev\n", "fix: missing evidence (#201)")
        attest_msg = (
            "chore(audit): retroactive attestation (#202)\n\n"
            f"Audited historical commits.\n{_attestation_block([direct_sha, evil_sha, missing_ev_sha], reason='retro-audit')}"
        )
        attest_sha = self.repo.commit("attest.txt", "attested\n", attest_msg)

        pr_meta = {
            201: self.repo.make_pr_meta(201, missing_ev_sha, title="fix: missing evidence"),
            202: self.repo.make_pr_meta(
                202,
                attest_sha,
                title="chore(audit): retroactive attestation",
                body="Mutable PR body intentionally without attestation block.",
            ),
        }

        def _verify(meta: Dict[str, Any]) -> tuple[bool, str]:
            if meta.get("number") == 202:
                return True, "valid dual-engine evidence"
            return False, "missing AIMBA_REVIEW_EVIDENCE"

        commits = [
            {"sha": direct_sha, "subject": "chore(ci): direct push without PR"},
            {"sha": evil_sha, "subject": "merge main into release (with manual resolution)"},
            {"sha": missing_ev_sha, "subject": "fix: missing evidence (#201)"},
            {"sha": attest_sha, "subject": "chore(audit): retroactive attestation (#202)"},
        ]
        verified, unverified = audit_integrated_commits(
            commits,
            lambda n: pr_meta.get(n),
            _verify,
            repo_dir=str(self.repo.work),
            main_sha=main2,
            integration_branch=self.repo.today,
            resolve_pr_number=lambda _: None,
        )
        self.assertEqual(unverified, [])
        self.assertEqual([v["commit"]["sha"] for v in verified], [direct_sha, evil_sha, missing_ev_sha, attest_sha])
        for rec in verified[:3]:
            self.assertEqual(rec["verified_via"], "retroactive_pr_attestation")
            self.assertEqual(rec["attested_by_pr"], 202)
            self.assertNotIn("reason", rec)
        self.assertNotIn("attested_by_pr", verified[3])

    def test_graphql_owner_reject_and_malformed_metadata_never_promote_ejected_ancestor(self) -> None:
        self.repo.git("checkout", "-b", self.repo.today)
        cases = (
            (
                "graphql_owner_reject_comment",
                {"labels": {"nodes": [{"name": "release-ejected"}]},
                 "comments": {"nodes": [{"body": "<!-- aimba-owner-reject-isolation: pr=#8201 owner=chatgpt -->"}]}},
                False,
            ),
            (
                "graphql_hard_label",
                {"labels": {"nodes": [{"name": "do-not-merge"}]},
                 "comments": {"nodes": []}},
                False,
            ),
            (
                "malformed_comments_container",
                {"labels": {"nodes": [{"name": "release-ejected"}]},
                 "comments": {"edges": []}},
                False,
            ),
            (
                "missing_optional_comments_is_compatible",
                {"labels": {"nodes": []}},
                True,
            ),
        )
        for offset, (name, pr_meta, should_promote) in enumerate(cases):
            with self.subTest(case=name):
                ancestor_sha = self.repo.commit(f"{name}-ancestor.txt", "ancestor\n", f"feat: ancestor {name}")
                attestor_pr = 8201 + offset
                message = (
                    f"chore(audit): attestor #{attestor_pr}\n\n"
                    f"{_attestation_block([ancestor_sha], reason='audited') }"
                )
                attestor_sha = self.repo.commit(f"{name}-attestor.txt", "attestor\n", message)
                verified = [{
                    "pr_number": attestor_pr,
                    "commit": {"sha": attestor_sha, "message": message},
                    "pr_meta": {
                        "state": "MERGED", "mergedAt": "2026-12-14T02:00:00Z",
                        "mergeCommit": {"oid": attestor_sha},
                    },
                }]
                blocked = [{
                    "pr_number": 8200 + offset,
                    "commit": {"sha": ancestor_sha},
                    "reason": "release-ejected",
                    "pr_meta": pr_meta,
                }]
                result, remaining = int_helpers.apply_retroactive_pr_attestations(
                    verified, [], repo_dir=str(self.repo.work),
                    commit_order={ancestor_sha: 0, attestor_sha: 1},
                    append_verified_via_fn=lambda record, method: record.update({"verified_via": method}),
                    blocked_attestors=blocked,
                )
                promoted = [item for item in result if item.get("commit", {}).get("sha") == ancestor_sha]
                self.assertEqual(bool(promoted), should_promote)
                self.assertEqual(remaining, [])
                if should_promote:
                    self.assertEqual(promoted[0].get("attested_by_pr"), attestor_pr)
                else:
                    self.assertEqual(len(result), 1)

    def test_malformed_pr_metadata_cannot_be_laundered_by_later_attestation(self) -> None:
        self.repo.git("checkout", "-b", self.repo.today)
        ancestor_sha = self.repo.commit("malformed-ancestor.txt", "ancestor\n", "feat: malformed PR metadata")
        attestor_pr = 8299
        message = (
            f"chore(audit): attestor #{attestor_pr}\n\n"
            f"{_attestation_block([ancestor_sha], reason='audited')}"
        )
        attestor_sha = self.repo.commit("malformed-attestor.txt", "attestor\n", message)
        verified = [{
            "pr_number": attestor_pr,
            "commit": {"sha": attestor_sha, "message": message},
            "pr_meta": {
                "state": "MERGED", "mergedAt": "2026-12-14T02:00:00Z",
                "mergeCommit": {"oid": attestor_sha},
            },
        }]
        malformed = {
            "pr_number": 8298,
            "commit": {"sha": ancestor_sha},
            "reason": "PR labels metadata is missing or malformed",
            "metadata_validation_error": "PR labels metadata is missing or malformed",
        }
        result, remaining = int_helpers.apply_retroactive_pr_attestations(
            verified, [malformed], repo_dir=str(self.repo.work),
            commit_order={ancestor_sha: 0, attestor_sha: 1},
            append_verified_via_fn=lambda record, method: record.update({"verified_via": method}),
        )
        self.assertEqual([item["commit"]["sha"] for item in result], [attestor_sha])
        self.assertEqual(remaining, [malformed])


    def test_negative_attestation_rejections_fail_closed(self) -> None:
        self.repo.git("checkout", "-b", self.repo.today)
        direct_sha = self.repo.commit("direct.txt", "d\n", "chore: direct push")
        self.repo.git("checkout", "-b", "branch-no-msg-attest")
        no_msg_attest_sha = self.repo.commit("att_nom.txt", "nm\n", "chore: merged PR without commit attestation (#302)")
        self.repo.git("checkout", self.repo.today)
        # Create future_sha on a side branch? No, create attest_sha first then future_sha so future_sha is NOT ancestor of attest_sha.
        # Put valid attestation for direct_sha and a non-ancestor SHA in attest_sha's immutable commit message.
        # We compute future_sha after attest_sha; also test a random non-ancestor SHA in commit message.
        non_ancestor_sha = "f" * 40
        attest_sha = self.repo.commit(
            "att.txt",
            "a\n",
            f"chore: attest (#301)\n\n{_attestation_block([direct_sha, non_ancestor_sha])}",
        )
        future_sha = self.repo.commit("future.txt", "f\n", "chore: future direct push")

        # 1) Attesting PR missing evidence -> rejected
        meta_valid_body = self.repo.make_pr_meta(
            301, attest_sha, body=_attestation_block([direct_sha, future_sha]),
        )
        v1, u1 = audit_integrated_commits(
            [{"sha": direct_sha, "subject": "chore: direct push"}, {"sha": attest_sha, "subject": "chore: attest (#301)"}],
            lambda n: meta_valid_body if n == 301 else None,
            lambda _m: (False, "no evidence"),
            repo_dir=str(self.repo.work),
            integration_branch=self.repo.today,
            resolve_pr_number=lambda _: None,
        )
        self.assertEqual(v1, [])
        self.assertEqual(len(u1), 2)

        # 2) Attesting PR unmerged -> rejected
        meta_open = self.repo.make_pr_meta(
            301, attest_sha, state="OPEN", merged_at=None, body=_attestation_block([direct_sha]),
        )
        v2, u2 = audit_integrated_commits(
            [{"sha": direct_sha, "subject": "chore: direct push"}, {"sha": attest_sha, "subject": "chore: attest (#301)"}],
            lambda n: meta_open if n == 301 else None,
            lambda _m: (True, "ok"),
            repo_dir=str(self.repo.work),
            integration_branch=self.repo.today,
            resolve_pr_number=lambda _: None,
        )
        self.assertEqual(v2, [])
        self.assertEqual(len(u2), 2)

        # 3) Future commit (not ancestor of attest_sha) -> rejected while ancestor passes
        v3, u3 = audit_integrated_commits(
            [
                {"sha": direct_sha, "subject": "chore: direct push"},
                {"sha": attest_sha, "subject": "chore: attest (#301)"},
                {"sha": future_sha, "subject": "chore: future direct push"},
            ],
            lambda n: meta_valid_body if n == 301 else None,
            lambda _m: (True, "ok"),
            repo_dir=str(self.repo.work),
            integration_branch=self.repo.today,
            resolve_pr_number=lambda _: None,
        )
        self.assertEqual([x["commit"]["sha"] for x in v3], [direct_sha, attest_sha])
        self.assertEqual([x["commit"]["sha"] for x in u3], [future_sha])

        # 4) Post-merge edit of mutable PR body (or PR comments) without commit message attestation -> rejected
        meta_mutable_body_only = self.repo.make_pr_meta(
            302, no_msg_attest_sha,
            body=_attestation_block([direct_sha], reason="post-merge body edit"),
            comments=[{"body": _attestation_block([direct_sha])}],
        )
        v4, u4 = audit_integrated_commits(
            [
                {"sha": direct_sha, "subject": "chore: direct push"},
                {"sha": no_msg_attest_sha, "subject": "chore: merged PR without commit attestation (#302)"},
            ],
            lambda n: meta_mutable_body_only if n == 302 else None,
            lambda _m: (True, "ok"),
            repo_dir=str(self.repo.work),
            integration_branch=self.repo.today,
            resolve_pr_number=lambda _: None,
        )
        self.assertEqual([x["commit"]["sha"] for x in v4], [no_msg_attest_sha])
        self.assertEqual([x["commit"]["sha"] for x in u4], [direct_sha])

        # 5) repo_dir=None -> cannot prove Git ancestry -> Fail-Closed rejected
        v5, u5 = audit_integrated_commits(
            [{"sha": direct_sha, "subject": "chore: direct push"}, {"sha": attest_sha, "subject": "chore: attest (#301)"}],
            lambda n: meta_valid_body if n == 301 else None,
            lambda _m: (True, "ok"),
            repo_dir=None,
            integration_branch=self.repo.today,
            resolve_pr_number=lambda _: None,
        )
        self.assertEqual([x["commit"]["sha"] for x in v5], [attest_sha])
        self.assertEqual([x["commit"]["sha"] for x in u5], [direct_sha])

    def test_linear_release_with_retroactive_attestation_uses_direct_base_ref(self) -> None:
        self.repo.git("checkout", "-b", self.repo.today)
        c401 = self.repo.commit("feat.txt", "feat\n", "feat: normal (#401)")
        direct_sha = self.repo.commit("ci-fix.txt", "ci\n", "chore(ci): direct push")
        c402 = self.repo.commit(
            "attest.txt",
            "ok\n",
            f"chore: attest direct push (#402)\n\n{_attestation_block([direct_sha], reason='audited direct push')}",
        )
        self.repo.git("push", "origin", self.repo.today)
        self.repo.git("checkout", "main")

        pr_meta = {
            401: self.repo.make_pr_meta(401, c401, title="feat: normal"),
            402: self.repo.make_pr_meta(
                402, c402, title="chore: attest direct push",
                body=_attestation_block([direct_sha], reason="audited direct push"),
            ),
        }
        gh = _LocalGH(self.repo.work, pr_meta)
        staging = self.repo.today.replace("release/", "release-staging/", 1)

        with (
            mock.patch("release_train_evidence.verify_rebased_review_evidence", return_value=(True, "ok", "exact")),
            mock.patch("scripts.ci._release_train_integration_sync.replay_verified_commits", side_effect=AssertionError("must not degrade to cherry-pick replay")) as replay_spy,
        ):
            base_sha, prs = audit_and_replay_integration_branch(
                gh, "oahcom/AiMemoryBrainArchitecture", str(self.repo.work), self.repo.main_sha,
                self.repo.today, staging, ("rt-gates",), timeout_per_pr=60,
                integration_sess_verifier=None, ejected=[],
                push_staging_fn=lambda: None, fetch_release_branch_fn=fetch_release_branch,
                audit_integrated_commits_fn=audit_integrated_commits,
                invoke_audit_fn=rt._invoke_audit_integrated_commits,
                emit_diagnostics_fn=lambda *_a, **_kw: {},
                initialize_staging_branch_fn=initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
                resolve_pr_number_by_commit_sha_fn=lambda *_a, **_kw: None,
                wait_for_checks_fn=lambda *_a, **_kw: (True, []),
                defer_ci_to_promotion=True,
            )

        replay_spy.assert_not_called()
        self.assertEqual(base_sha, c402)
        self.assertEqual([p.number for p in prs], [401, 402])

    def test_bridge_and_main_merge_preserve_linear_history_with_retroactive_attestation(self) -> None:
        self.repo.git("checkout", "-b", "release/2026-12-13")
        c411 = self.repo.commit("day13.txt", "day13\n", "feat: day13 (#411)")
        self.repo.git("push", "origin", "release/2026-12-13")

        self.repo.git("checkout", "-b", self.repo.today, "main")
        self.repo.git("merge", "--no-ff", "release/2026-12-13", "-m", "chore: bridge release/2026-12-13 into release/2026-12-14")
        self.repo.git("checkout", "main")
        main2 = self.repo.commit("hotfix.txt", "hotfix\n", "fix: hotfix on main")
        self.repo.git("push", "origin", "main")
        self.repo.git("checkout", self.repo.today)
        self.repo.git("merge", "--no-ff", "main", "-m", "merge main into release/2026-12-14")
        direct_sha = self.repo.commit("ci-fix.txt", "ci\n", "chore(ci): direct push")
        c412 = self.repo.commit(
            "attest.txt",
            "ok\n",
            f"chore: attest direct push (#412)\n\n{_attestation_block([direct_sha], reason='audited direct push')}",
        )
        self.repo.git("push", "origin", self.repo.today)
        self.repo.git("checkout", "main")

        pr_meta = {
            411: self.repo.make_pr_meta(411, c411, title="feat: day13", base_branch="release/2026-12-13"),
            412: self.repo.make_pr_meta(
                412, c412, title="chore: attest direct push",
                body=_attestation_block([direct_sha], reason="audited direct push"),
            ),
        }
        gh = _LocalGH(self.repo.work, pr_meta)
        staging = self.repo.today.replace("release/", "release-staging/", 1)

        with mock.patch("release_train_evidence.verify_rebased_review_evidence", return_value=(True, "ok", "exact")):
            base_sha, prs = audit_and_replay_integration_branch(
                gh, "oahcom/AiMemoryBrainArchitecture", str(self.repo.work), main2,
                self.repo.today, staging, ("rt-gates",), timeout_per_pr=60,
                integration_sess_verifier=None, ejected=[],
                push_staging_fn=lambda: None, fetch_release_branch_fn=fetch_release_branch,
                audit_integrated_commits_fn=audit_integrated_commits,
                invoke_audit_fn=rt._invoke_audit_integrated_commits,
                emit_diagnostics_fn=lambda *_a, **_kw: {},
                initialize_staging_branch_fn=initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
                resolve_pr_number_by_commit_sha_fn=lambda *_a, **_kw: None,
                wait_for_checks_fn=lambda *_a, **_kw: (True, []),
                defer_ci_to_promotion=True,
            )

        self.assertEqual([p.number for p in prs], [411, 412])
        # Linear history on main is preserved (zero merge commits in main2..base_sha)
        self.assertEqual(self.repo.git("rev-list", "--merges", f"{main2}..{base_sha}"), "")
        self.assertEqual(self.repo.git("rev-parse", f"{base_sha}^{{tree}}"), self.repo.git("rev-parse", f"{c412}^{{tree}}"))

    def test_blocking_labeled_pr_still_forces_cherry_pick_replay_exclusion(self) -> None:
        self.repo.git("checkout", "-b", self.repo.today)
        c501 = self.repo.commit("good.txt", "good\n", "feat: good (#501)")
        c502 = self.repo.commit("ejected.txt", "ejected\n", "feat: ejected (#502)")
        self.repo.git("push", "origin", self.repo.today)
        self.repo.git("checkout", "main")

        pr_meta = {
            501: self.repo.make_pr_meta(501, c501, title="feat: good"),
            502: self.repo.make_pr_meta(502, c502, title="feat: ejected", labels=["release-ejected"]),
        }
        gh = _LocalGH(self.repo.work, pr_meta)
        staging = self.repo.today.replace("release/", "release-staging/", 1)

        with mock.patch("release_train_evidence.verify_rebased_review_evidence", return_value=(True, "ok", "exact")):
            base_sha, prs = audit_and_replay_integration_branch(
                gh, "oahcom/AiMemoryBrainArchitecture", str(self.repo.work), self.repo.main_sha,
                self.repo.today, staging, ("rt-gates",), timeout_per_pr=60,
                integration_sess_verifier=None, ejected=[],
                push_staging_fn=lambda: None, fetch_release_branch_fn=fetch_release_branch,
                audit_integrated_commits_fn=audit_integrated_commits,
                invoke_audit_fn=rt._invoke_audit_integrated_commits,
                emit_diagnostics_fn=lambda *_a, **_kw: {},
                initialize_staging_branch_fn=initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
                resolve_pr_number_by_commit_sha_fn=lambda *_a, **_kw: None,
                wait_for_checks_fn=lambda *_a, **_kw: (True, []),
                defer_ci_to_promotion=True,
            )

        self.assertEqual([p.number for p in prs], [501])
        self.assertEqual(self.repo.git("show", f"{base_sha}:good.txt"), "good")
        proc = subprocess.run(["git", "cat-file", "-e", f"{base_sha}:ejected.txt"], cwd=self.repo.work, capture_output=True)
        self.assertNotEqual(proc.returncode, 0)


    def test_is_strict_git_ancestor_handles_timeout_and_oserror_fail_closed(self) -> None:
        self.repo.git("checkout", "-b", self.repo.today)
        direct_sha = self.repo.commit("d.txt", "d\n", "chore: direct")
        attest_sha = self.repo.commit(
            "a.txt",
            "a\n",
            f"chore: attest (#601)\n\n{_attestation_block([direct_sha])}",
        )
        for exc in (subprocess.TimeoutExpired(cmd=["git"], timeout=60), OSError("git unavailable")):
            with self.subTest(exc=type(exc).__name__):
                with mock.patch("scripts.ci._release_train_attestation_helpers.subprocess.run", side_effect=exc):
                    self.assertFalse(int_helpers._is_strict_git_ancestor(str(self.repo.work), direct_sha, attest_sha))

        meta = self.repo.make_pr_meta(601, attest_sha, title="chore: attest")
        orig_run = subprocess.run

        def _timeout_merge_base(cmd: Any, *args: Any, **kwargs: Any) -> Any:
            if isinstance(cmd, list) and "merge-base" in cmd:
                raise subprocess.TimeoutExpired(cmd=cmd, timeout=60)
            return orig_run(cmd, *args, **kwargs)

        with mock.patch("scripts.ci._release_train_attestation_helpers.subprocess.run", side_effect=_timeout_merge_base):
            verified, unverified = audit_integrated_commits(
                [
                    {"sha": direct_sha, "subject": "chore: direct"},
                    {"sha": attest_sha, "subject": "chore: attest (#601)"},
                ],
                lambda n: meta if n == 601 else None,
                lambda _m: (True, "ok"),
                repo_dir=str(self.repo.work),
                integration_branch=self.repo.today,
            )
        self.assertEqual([x["commit"]["sha"] for x in verified], [attest_sha])
        self.assertEqual([x["commit"]["sha"] for x in unverified], [direct_sha])

    def test_chained_attestation_a_attests_b_b_attests_c_is_rejected(self) -> None:
        self.repo.git("checkout", "-b", self.repo.today)
        sha_c = self.repo.commit("c.txt", "c\n", "chore: unverified C")
        sha_b = self.repo.commit(
            "b.txt",
            "b\n",
            f"chore: unverified B attesting C (#701)\n\n{_attestation_block([sha_c], reason='chain attempt')}",
        )
        sha_a = self.repo.commit(
            "a.txt",
            "a\n",
            f"chore: verified A attesting B (#702)\n\n{_attestation_block([sha_b], reason='attest B only')}",
        )
        pr_meta = {
            701: self.repo.make_pr_meta(701, sha_b, title="chore: unverified B attesting C"),
            702: self.repo.make_pr_meta(702, sha_a, title="chore: verified A attesting B"),
        }

        def _verify(meta: Dict[str, Any]) -> tuple[bool, str]:
            if meta.get("number") == 702:
                return True, "valid dual-engine evidence"
            return False, "missing AIMBA_REVIEW_EVIDENCE"

        commits = [
            {"sha": sha_c, "subject": "chore: unverified C"},
            {"sha": sha_b, "subject": "chore: unverified B attesting C (#701)"},
            {"sha": sha_a, "subject": "chore: verified A attesting B (#702)"},
        ]
        verified, unverified = audit_integrated_commits(
            commits,
            lambda n: pr_meta.get(n),
            _verify,
            repo_dir=str(self.repo.work),
            integration_branch=self.repo.today,
        )
        self.assertEqual([x["commit"]["sha"] for x in verified], [sha_b, sha_a])
        self.assertEqual([x["commit"]["sha"] for x in unverified], [sha_c])

        # Even if apply_retroactive_pr_attestations is invoked again, retroactively-promoted B cannot attest C
        verified_2, unverified_2 = int_helpers.apply_retroactive_pr_attestations(
            verified,
            unverified,
            repo_dir=str(self.repo.work),
            commit_order={sha_c: 0, sha_b: 1, sha_a: 2},
            append_verified_via_fn=lambda rec, m: rec.__setitem__("verified_via", m),
        )
        self.assertEqual([x["commit"]["sha"] for x in verified_2], [sha_b, sha_a])
        self.assertEqual([x["commit"]["sha"] for x in unverified_2], [sha_c])

    def test_ejected_attesting_pr_skips_retroactively_attested_bare_commit(self) -> None:
        self.repo.git("checkout", "-b", self.repo.today)
        bare_sha = self.repo.commit("bare.txt", "bare\n", "chore(ci): direct bare commit")
        attest_sha = self.repo.commit(
            "attest_ej.txt",
            "attest\n",
            f"feat: attest bare commit (#801)\n\n{_attestation_block([bare_sha], reason='retro-audit')}",
        )
        good_sha = self.repo.commit("good_after.txt", "good\n", "feat: subsequent good pr (#802)")
        self.repo.git("push", "origin", self.repo.today)
        self.repo.git("checkout", "main")

        pr_meta = {
            801: self.repo.make_pr_meta(801, attest_sha, title="feat: attest bare commit", labels=["release-ejected"]),
            802: self.repo.make_pr_meta(802, good_sha, title="feat: subsequent good pr"),
        }
        commits = [
            {"sha": bare_sha, "subject": "chore(ci): direct bare commit"},
            {"sha": attest_sha, "subject": "feat: attest bare commit (#801)"},
            {"sha": good_sha, "subject": "feat: subsequent good pr (#802)"},
        ]
        verified, unverified = audit_integrated_commits(
            commits,
            lambda n: pr_meta.get(n),
            lambda _m: (True, "ok"),
            repo_dir=str(self.repo.work),
            main_sha=self.repo.main_sha,
            integration_branch=self.repo.today,
            resolve_pr_number=lambda _: None,
        )
        self.assertEqual([x["commit"]["sha"] for x in verified], [good_sha])
        self.assertEqual([x["commit"]["sha"] for x in unverified], [attest_sha])
        self.assertEqual(unverified[0]["reason"], "blocked_attestor:release-ejected")

        gh = _LocalGH(self.repo.work, pr_meta)
        staging = self.repo.today.replace("release/", "release-staging/", 1)
        ejected_list: List[Dict[str, Any]] = []
        with mock.patch("release_train_evidence.verify_rebased_review_evidence", return_value=(True, "ok", "exact")):
            base_sha, prs = audit_and_replay_integration_branch(
                gh, "oahcom/AiMemoryBrainArchitecture", str(self.repo.work), self.repo.main_sha,
                self.repo.today, staging, ("rt-gates",), timeout_per_pr=60,
                integration_sess_verifier=None, ejected=ejected_list,
                push_staging_fn=lambda: None, fetch_release_branch_fn=fetch_release_branch,
                audit_integrated_commits_fn=audit_integrated_commits,
                invoke_audit_fn=rt._invoke_audit_integrated_commits,
                emit_diagnostics_fn=lambda *_a, **_kw: {},
                initialize_staging_branch_fn=initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
                resolve_pr_number_by_commit_sha_fn=lambda *_a, **_kw: None,
                wait_for_checks_fn=lambda *_a, **_kw: (True, []),
                defer_ci_to_promotion=True,
            )
        self.assertEqual([p.number for p in prs], [802])
        self.assertEqual(ejected_list, [])
        self.assertEqual(self.repo.git("show", f"{base_sha}:good_after.txt"), "good")
        for excluded in ("bare.txt", "attest_ej.txt"):
            proc = subprocess.run(["git", "cat-file", "-e", f"{base_sha}:{excluded}"], cwd=self.repo.work, capture_output=True)
            self.assertNotEqual(proc.returncode, 0)

    def test_unassociated_bare_commit_remains_fail_closed_even_with_ejected_attestor(self) -> None:
        self.repo.git("checkout", "-b", self.repo.today)
        attested_bare = self.repo.commit("attested_bare.txt", "ab\n", "chore: attested bare")
        unassoc_bare = self.repo.commit("unassoc_bare.txt", "ub\n", "chore: unassociated bare")
        attest_sha = self.repo.commit(
            "attest_ej2.txt",
            "a\n",
            f"feat: ejected attestor (#803)\n\n{_attestation_block([attested_bare], reason='only one')}",
        )
        pr_meta = {
            803: self.repo.make_pr_meta(803, attest_sha, title="feat: ejected attestor", labels=["release-ejected"]),
        }
        commits = [
            {"sha": attested_bare, "subject": "chore: attested bare"},
            {"sha": unassoc_bare, "subject": "chore: unassociated bare"},
            {"sha": attest_sha, "subject": "feat: ejected attestor (#803)"},
        ]
        verified, unverified = audit_integrated_commits(
            commits,
            lambda n: pr_meta.get(n),
            lambda _m: (True, "ok"),
            repo_dir=str(self.repo.work),
            main_sha=self.repo.main_sha,
            integration_branch=self.repo.today,
            resolve_pr_number=lambda _: None,
        )
        self.assertEqual(verified, [])
        self.assertEqual([x["commit"]["sha"] for x in unverified], [unassoc_bare, attest_sha])
        self.assertEqual(unverified[1]["reason"], "blocked_attestor:release-ejected")

    def test_non_bare_pr_with_failed_evidence_not_skipped_by_ejected_attestor(self) -> None:
        self.repo.git("checkout", "-b", self.repo.today)
        bad_pr_sha = self.repo.commit("bad_pr.txt", "bad\n", "feat: unverified pr (#804)")
        attest_sha = self.repo.commit(
            "attest_ej3.txt",
            "a\n",
            f"feat: ejected attestor (#805)\n\n{_attestation_block([bad_pr_sha], reason='should not skip pr')}",
        )
        pr_meta = {
            804: self.repo.make_pr_meta(804, bad_pr_sha, title="feat: unverified pr"),
            805: self.repo.make_pr_meta(805, attest_sha, title="feat: ejected attestor", labels=["release-ejected"]),
        }
        commits = [
            {"sha": bad_pr_sha, "subject": "feat: unverified pr (#804)"},
            {"sha": attest_sha, "subject": "feat: ejected attestor (#805)"},
        ]
        verified, unverified = audit_integrated_commits(
            commits,
            lambda n: pr_meta.get(n),
            lambda m: (False, "missing_evidence") if m["number"] == 804 else (True, "ok"),
            repo_dir=str(self.repo.work),
            main_sha=self.repo.main_sha,
            integration_branch=self.repo.today,
        )
        self.assertEqual(verified, [])
        self.assertEqual(len(unverified), 2)
        self.assertEqual(unverified[0]["commit"]["sha"], bad_pr_sha)
        self.assertEqual(unverified[0].get("pr_number"), 804)
        self.assertEqual(unverified[1]["commit"]["sha"], attest_sha)
        self.assertEqual(unverified[1]["reason"], "blocked_attestor:release-ejected")

if __name__ == "__main__":
    unittest.main()


class PartialBatchTailAttestationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="aimba-tail-attest-")
        self.repo = _RealGitRepo(Path(self.temp.name))

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_partial_batch_tail_attestation_unblocks_head_without_replaying_tail_out_of_order(self) -> None:
        self.repo.git("checkout", "-b", self.repo.today)
        c0 = self.repo.commit("direct0.txt", "direct0\n", "chore(ci): unverified direct push at pos 0")
        c1 = self.repo.commit("f1.txt", "f1\n", "feat: pr1 (#801)")
        c2 = self.repo.commit("f2.txt", "f2\n", "feat: pr2 (#802)")
        c3 = self.repo.commit("f3.txt", "f3\n", "feat: pr3 (#803)")
        c4 = self.repo.commit(
            "attest4.txt",
            "attest4\n",
            f"chore(audit): retroactive attestation (#804)\n\n{_attestation_block([c0], reason='audited pos 0')}",
        )
        self.repo.git("push", "origin", self.repo.today)
        self.repo.git("checkout", "main")

        pr_meta = {
            801: self.repo.make_pr_meta(801, c1, title="feat: pr1"),
            802: self.repo.make_pr_meta(802, c2, title="feat: pr2"),
            803: self.repo.make_pr_meta(803, c3, title="feat: pr3"),
            804: self.repo.make_pr_meta(804, c4, title="chore(audit): retroactive attestation"),
        }
        gh = _LocalGH(self.repo.work, pr_meta)
        staging = self.repo.today.replace("release/", "release-staging/", 1)
        batch_state: Dict[str, Any] = {}

        with mock.patch("release_train_evidence.verify_rebased_review_evidence", return_value=(True, "ok", "exact")):
            base_sha, prs = audit_and_replay_integration_branch(
                gh, "oahcom/AiMemoryBrainArchitecture", str(self.repo.work), self.repo.main_sha,
                self.repo.today, staging, ("rt-gates",), timeout_per_pr=60,
                integration_sess_verifier=None, ejected=[],
                push_staging_fn=lambda: None, fetch_release_branch_fn=fetch_release_branch,
                audit_integrated_commits_fn=audit_integrated_commits,
                invoke_audit_fn=rt._invoke_audit_integrated_commits,
                emit_diagnostics_fn=lambda *_a, **_kw: {},
                initialize_staging_branch_fn=initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
                resolve_pr_number_by_commit_sha_fn=lambda *_a, **_kw: None,
                wait_for_checks_fn=lambda *_a, **_kw: (True, []),
                max_commits=2,
                batch_state=batch_state,
                isolate_unverified=False,
                defer_ci_to_promotion=True,
            )

        self.assertTrue(batch_state.get("partial_batch"))
        self.assertFalse(batch_state.get("cap_starved"))
        self.assertEqual(batch_state.get("selected_commits"), 2)
        # max_commits=2 is a hard cap on replayed commits. The atomic unit (c0, #804) has size 2
        # and fits within the cap by deferring trailing independent commit #801 (c1), so head
        # unblocks without starving while #801-#803 remain un-replayed.
        self.assertEqual([pr.number for pr in prs], [804])
        tree_files = set(
            subprocess.check_output(
                ["git", "ls-tree", "-r", "--name-only", base_sha],
                cwd=self.repo.work,
                text=True,
            ).splitlines()
        )
        for kept_file in ("direct0.txt", "attest4.txt"):
            self.assertIn(kept_file, tree_files)
        for deferred_file in ("f1.txt", "f2.txt", "f3.txt"):
            self.assertNotIn(deferred_file, tree_files)
        self.assertEqual(
            set(batch_state.get("cap_deferred_commits") or []), {c1},
        )

    def test_partial_batch_tail_attestation_unverified_and_blocked_attestor_symmetry(self) -> None:
        import contextlib as _contextlib
        import io as _io

        self.repo.git("checkout", "-b", self.repo.today)
        c0_pr = self.repo.commit("pr0.txt", "pr0\n", "fix: missing evidence at pos 0 (#810)")
        c1 = self.repo.commit("f1.txt", "f1\n", "feat: pr1 (#811)")
        c2 = self.repo.commit("f2.txt", "f2\n", "feat: pr2 (#812)")
        c3 = self.repo.commit("f3.txt", "f3\n", "feat: pr3 (#813)")
        c4 = self.repo.commit(
            "attest4.txt",
            "attest4\n",
            f"chore(audit): tail attest (#814)\n\n{_attestation_block([c0_pr], reason='tail attempt')}",
        )
        self.repo.git("push", "origin", self.repo.today)
        self.repo.git("checkout", "main")
        staging = self.repo.today.replace("release/", "release-staging/", 1)

        pr_meta_base = {
            810: self.repo.make_pr_meta(810, c0_pr, title="fix: missing evidence at pos 0"),
            811: self.repo.make_pr_meta(811, c1, title="feat: pr1"),
            812: self.repo.make_pr_meta(812, c2, title="feat: pr2"),
            813: self.repo.make_pr_meta(813, c3, title="feat: pr3"),
            814: self.repo.make_pr_meta(814, c4, title="chore(audit): tail attest"),
        }
        gh1 = _LocalGH(self.repo.work, pr_meta_base)

        def _verify_reject_810_and_814(*_args: Any, **kwargs: Any) -> tuple[bool, str, str]:
            if kwargs.get("pr_number") in (810, 814):
                return False, "missing AIMBA_REVIEW_EVIDENCE", ""
            return True, "ok", "exact"

        # Case 1: Tail attestor PR #814 fails verify_evidence -> Fail-Closed rejected.
        with mock.patch("release_train_evidence.verify_rebased_review_evidence", side_effect=_verify_reject_810_and_814):
            with self.assertRaises(IntegrationAuditBlockedError) as ctx1:
                audit_and_replay_integration_branch(
                    gh1, "oahcom/AiMemoryBrainArchitecture", str(self.repo.work), self.repo.main_sha,
                    self.repo.today, staging, ("rt-gates",), timeout_per_pr=60,
                    integration_sess_verifier=None, ejected=[],
                    push_staging_fn=lambda: None, fetch_release_branch_fn=fetch_release_branch,
                    audit_integrated_commits_fn=audit_integrated_commits,
                    invoke_audit_fn=rt._invoke_audit_integrated_commits,
                    emit_diagnostics_fn=lambda *_a, **_kw: {},
                    initialize_staging_branch_fn=initialize_staging_branch,
                    eject_replay_failures_fn=lambda *_a, **_kw: None,
                    resolve_pr_number_by_commit_sha_fn=lambda *_a, **_kw: None,
                    wait_for_checks_fn=lambda *_a, **_kw: (True, []),
                    max_commits=2,
                    isolate_unverified=False,
                    defer_ci_to_promotion=True,
                )
        self.assertEqual([u["commit_sha"] for u in ctx1.exception.unverified_commits], [c0_pr])

        # Case 2: Tail attestor PR #814 carries blocking label -> Fail-Closed rejected for non-bare PR commit.
        pr_meta_blocked = {
            **pr_meta_base,
            814: self.repo.make_pr_meta(814, c4, title="chore(audit): tail attest", labels=["release-ejected"]),
        }
        gh2 = _LocalGH(self.repo.work, pr_meta_blocked)

        def _verify_reject_810_only(*_args: Any, **kwargs: Any) -> tuple[bool, str, str]:
            if kwargs.get("pr_number") == 810:
                return False, "missing AIMBA_REVIEW_EVIDENCE", ""
            return True, "ok", "exact"

        with mock.patch("release_train_evidence.verify_rebased_review_evidence", side_effect=_verify_reject_810_only):
            with self.assertRaises(IntegrationAuditBlockedError) as ctx2:
                audit_and_replay_integration_branch(
                    gh2, "oahcom/AiMemoryBrainArchitecture", str(self.repo.work), self.repo.main_sha,
                    self.repo.today, staging, ("rt-gates",), timeout_per_pr=60,
                    integration_sess_verifier=None, ejected=[],
                    push_staging_fn=lambda: None, fetch_release_branch_fn=fetch_release_branch,
                    audit_integrated_commits_fn=audit_integrated_commits,
                    invoke_audit_fn=rt._invoke_audit_integrated_commits,
                    emit_diagnostics_fn=lambda *_a, **_kw: {},
                    initialize_staging_branch_fn=initialize_staging_branch,
                    eject_replay_failures_fn=lambda *_a, **_kw: None,
                    resolve_pr_number_by_commit_sha_fn=lambda *_a, **_kw: None,
                    wait_for_checks_fn=lambda *_a, **_kw: (True, []),
                    max_commits=2,
                    isolate_unverified=False,
                    defer_ci_to_promotion=True,
                )
        self.assertEqual([u["commit_sha"] for u in ctx2.exception.unverified_commits], [c0_pr])

        # Case 3: _read_git_commit_message logs warning on failure (never silent swallow).
        err_buf = _io.StringIO()
        with mock.patch("scripts.ci._release_train_integration_helpers.subprocess.run", side_effect=OSError("git boom")), \
             _contextlib.redirect_stderr(err_buf):
            self.assertIsNone(int_helpers._read_git_commit_message(str(self.repo.work), c4))
        self.assertIn("WARNING: git show failed", err_buf.getvalue())

    def test_blocked_attestor_ledger_row_is_never_promoted_by_later_attestation(self) -> None:
        """A hard-blocked commit stays out of verified but is explained in the unverified ledger."""
        self.repo.git("checkout", "-b", self.repo.today)
        blocked_sha = self.repo.commit("blocked.txt", "blocked\n", "feat: blocked ancestor (#821)")
        attestor_sha = self.repo.commit(
            "attest.txt", "attest\n",
            f"chore(audit): attest blocked ancestor (#822)\n\n{_attestation_block([blocked_sha], reason='audited')}",
        )
        self.repo.git("push", "origin", self.repo.today)
        self.repo.git("checkout", "main")

        pr_meta = {
            821: self.repo.make_pr_meta(
                821, blocked_sha, title="feat: blocked ancestor", labels=["do-not-merge"],
            ),
            822: self.repo.make_pr_meta(822, attestor_sha, title="chore(audit): attest blocked ancestor"),
        }
        verified, unverified = audit_integrated_commits(
            [
                {"sha": blocked_sha, "subject": "feat: blocked ancestor (#821)"},
                {"sha": attestor_sha, "subject": "chore(audit): attest blocked ancestor (#822)"},
            ],
            lambda number: pr_meta.get(number),
            lambda _meta: (True, "ok"),
            repo_dir=str(self.repo.work),
            integration_branch=self.repo.today,
        )
        self.assertEqual([record["commit"]["sha"] for record in verified], [attestor_sha])
        self.assertEqual([record["commit"]["sha"] for record in unverified], [blocked_sha])
        self.assertEqual(unverified[0]["reason"], "blocked_attestor:do-not-merge")
        self.assertIs(unverified[0]["blocked_attestor"], True)
        self.assertEqual(len(verified) + len(unverified), 2)

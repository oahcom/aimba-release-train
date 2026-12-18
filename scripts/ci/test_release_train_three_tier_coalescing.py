"""Tests for 3-tier release-train coalescing and fail-closed invariants."""
from __future__ import annotations

import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple

from scripts.ci import release_train_git_utils as rtgu
from scripts.ci._release_train_attestation_helpers import apply_retroactive_pr_attestations
from scripts.ci.release_train_integration import audit_integrated_commits


def _run_git(repo: Path, args: Sequence[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        check=False,
    )


def _ok(repo: Path, *args: str) -> str:
    proc = _run_git(repo, args)
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr or proc.stdout}")
    return proc.stdout.strip()


def _init_repo(tmp: Path) -> Tuple[Path, str]:
    repo = tmp / "repo"
    repo.mkdir()
    _ok(repo, "init", "-b", "main")
    _ok(repo, "config", "user.name", "Tester")
    _ok(repo, "config", "user.email", "tester@example.invalid")
    (repo / "base.txt").write_text("base\n", encoding="utf-8")
    _ok(repo, "add", ".")
    _ok(repo, "commit", "-m", "base on main")
    return repo, _ok(repo, "rev-parse", "HEAD")


def _attestation_block(shas: List[str], *, reason: str = "audited") -> str:
    payload = {"version": 1, "attested_commits": shas, "reason": reason}
    return f"<!-- aimba-retroactive-attestation: {json.dumps(payload)} -->"


def _commit(repo: Path, files: Dict[str, str], message: str) -> str:
    for rel, content in files.items():
        (repo / rel).write_text(content, encoding="utf-8")
    _ok(repo, "add", "-A")
    _ok(repo, "-c", "user.name=Tester", "-c", "user.email=tester@example.invalid", "commit", "-m", message)
    return _ok(repo, "rev-parse", "HEAD")






class Tier3SupersedesAndAttestationTests(unittest.TestCase):
    def test_missing_ancestor_with_verified_supersedes_trailer_still_ejects(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-t3-real-") as tmp:
            repo, main_sha = _init_repo(Path(tmp))
            _ok(repo, "checkout", "-b", "release/2026-12-16")
            (repo / "dep.txt").write_text("r0\n", encoding="utf-8")
            _ok(repo, "add", "dep.txt")
            _ok(repo, "commit", "-m", "ancestor R0 (#7000)")

            (repo / "dep.txt").write_text("a-prime\n", encoding="utf-8")
            _ok(repo, "commit", "-am", "commit A' (#7001)")
            a_prime_sha = _ok(repo, "rev-parse", "HEAD")

            (repo / "dep.txt").write_text("b-final\n", encoding="utf-8")
            _ok(repo, "commit", "-am", f"fix: supersede A' (#7002)\n\nSupersedes-Commit: {a_prime_sha}")
            b_sha = _ok(repo, "rev-parse", "HEAD")

            _ok(repo, "checkout", "-b", "release-staging/t3", main_sha)
            status, err = rtgu._replay_one_commit(
                {"commit": {"sha": a_prime_sha}, "pr_number": 7001},
                lambda args: _run_git(repo, args),
                later_items=[{"commit": {"sha": b_sha}, "pr_number": 7002, "pr_meta": {"number": 7002, "headRefOid": b_sha}, "review_evidence": {"verified_head_sha": b_sha, "verified_via": "ci_gate"}}],
                convergence_ref=b_sha,
            )
            self.assertEqual(status, "failed")
            self.assertIsNotNone(err)
            assert err is not None
            self.assertEqual(err["reason"], "cherry_pick_blocked_by_missing_ancestor")
            self.assertTrue(err.get("transient"))

    def test_real_supersedes_commit_trailer_without_aimba_prefix_without_verified_evidence_refuses_reconcile(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-t3-real-neg-") as tmp:
            repo, main_sha = _init_repo(Path(tmp))
            _ok(repo, "checkout", "-b", "release/2026-12-16")
            (repo / "dep.txt").write_text("r0\n", encoding="utf-8")
            _ok(repo, "add", "dep.txt")
            _ok(repo, "commit", "-m", "ancestor R0 (#7010)")

            (repo / "dep.txt").write_text("a-prime\n", encoding="utf-8")
            _ok(repo, "commit", "-am", "commit A' (#7011)")
            a_prime_sha = _ok(repo, "rev-parse", "HEAD")

            (repo / "dep.txt").write_text("b-final\n", encoding="utf-8")
            _ok(repo, "commit", "-am", f"fix: supersede A' (#7012)\n\nSupersedes-Commit: {a_prime_sha}")
            b_sha = _ok(repo, "rev-parse", "HEAD")

            untrusted_later_cases = [
                [{"commit": {"sha": b_sha}, "pr_number": 7012}],
                [{"commit": {"sha": b_sha}, "pr_number": 7012, "attested_by_pr": 7099, "pr_meta": {"number": 7012, "headRefOid": b_sha}, "review_evidence": {"verified_head_sha": b_sha, "verified_via": "retroactive_pr_attestation"}}],
                [{"commit": {"sha": b_sha}, "pr_number": 7012, "pr_meta": {"number": 7012, "headRefOid": b_sha}, "review_evidence": {"verified_head_sha": "f" * 40, "verified_via": "ci_gate"}}],
            ]
            for idx, later_items in enumerate(untrusted_later_cases):
                _ok(repo, "checkout", "-B", f"release-staging/t3-neg-{idx}", main_sha)
                status, err = rtgu._replay_one_commit(
                    {"commit": {"sha": a_prime_sha}, "pr_number": 7011},
                    lambda args: _run_git(repo, args),
                    later_items=later_items,
                    convergence_ref=b_sha,
                )
                self.assertEqual(status, "failed")
                self.assertIsNotNone(err)

    def test_retroactively_promoted_commit_cannot_attest_or_supersede_others(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-t3-retro-") as tmp:
            repo, main_sha = _init_repo(Path(tmp))
            _ok(repo, "checkout", "-b", "release/2026-12-16")
            (repo / "x.txt").write_text("x\n", encoding="utf-8")
            _ok(repo, "add", "x.txt")
            _ok(repo, "commit", "-m", "bare commit c0")
            c0 = _ok(repo, "rev-parse", "HEAD")

            (repo / "y.txt").write_text("y\n", encoding="utf-8")
            _ok(repo, "add", "y.txt")
            _ok(repo, "commit", "-m", f"retroactive c1\n\n{_attestation_block([c0])}")
            c1 = _ok(repo, "rev-parse", "HEAD")

            (repo / "z.txt").write_text("z\n", encoding="utf-8")
            _ok(repo, "add", "z.txt")
            _ok(repo, "commit", "-m", f"direct c2 (#7100)\n\n{_attestation_block([c1])}")
            c2 = _ok(repo, "rev-parse", "HEAD")

            unverified = [
                {"commit": {"sha": c0, "subject": "bare commit c0"}, "pr_number": None, "confirmed_bare_commit": True, "reason": "no PR"},
                {"commit": {"sha": c1, "subject": "retroactive c1"}, "pr_number": None, "confirmed_bare_commit": True, "reason": "no PR"},
            ]
            verified = [
                {
                    "commit": {"sha": c2, "subject": "direct c2 (#7100)"},
                    "pr_number": 7100,
                    "pr_meta": {
                        "number": 7100,
                        "state": "MERGED",
                        "mergedAt": "2026-12-16T00:00:00Z",
                        "mergeCommit": {"oid": c2},
                    },
                }
            ]
            order = {c0: 0, c1: 1, c2: 2}
            v_out, u_out = apply_retroactive_pr_attestations(
                verified,
                unverified,
                repo_dir=str(repo),
                commit_order=order,
                append_verified_via_fn=lambda rec, via: rec.setdefault("verified_via", []).append(via),
            )
            # c2 attests c1, but retroactively promoted c1 MUST NOT attest c0
            self.assertEqual([x["commit"]["sha"] for x in v_out], [c1, c2])
            self.assertEqual([x["commit"]["sha"] for x in u_out], [c0])
            # Retroactively promoted c1 also MUST NOT supersede earlier commits
            retro_item = {
                "commit": {"sha": c1, "message": f"Supersedes-Commit: {c0}"},
                "pr_number": None,
                "attested_by_pr": 7100,
            }
            self.assertEqual(rtgu._extract_superseded_commit_refs(retro_item), ())

    def test_attestor_invalid_merge_state_or_oid_stays_unverified(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-t3-att-fail-") as tmp:
            repo, _ = _init_repo(Path(tmp))
            _ok(repo, "checkout", "-b", "release/2026-12-16")
            (repo / "a.txt").write_text("a\n", encoding="utf-8")
            _ok(repo, "add", "a.txt")
            _ok(repo, "commit", "-m", "bare commit")
            c0 = _ok(repo, "rev-parse", "HEAD")

            (repo / "b.txt").write_text("b\n", encoding="utf-8")
            _ok(repo, "add", "b.txt")
            _ok(repo, "commit", "-m", f"bad attestor (#7200)\n\n{_attestation_block([c0])}")
            c1 = _ok(repo, "rev-parse", "HEAD")

            for bad_meta in (
                {"number": 7200, "state": "OPEN", "mergedAt": "2026-12-16T00:00:00Z", "mergeCommit": {"oid": c1}},
                {"number": 7200, "state": "MERGED", "mergedAt": "", "mergeCommit": {"oid": c1}},
                {"number": 7200, "state": "MERGED", "mergedAt": "2026-12-16T00:00:00Z", "mergeCommit": {"oid": "f" * 40}},
            ):
                v_out, u_out = apply_retroactive_pr_attestations(
                    [{"commit": {"sha": c1}, "pr_number": 7200, "pr_meta": bad_meta}],
                    [{"commit": {"sha": c0}, "pr_number": None, "confirmed_bare_commit": True, "reason": "no PR"}],
                    repo_dir=str(repo),
                    commit_order={c0: 0, c1: 1},
                    append_verified_via_fn=lambda rec, via: None,
                )
                self.assertEqual([x["commit"]["sha"] for x in u_out], [c0])
                self.assertEqual(len(v_out), 1)

    def test_cross_batch_tail_attestation_27cfd2cf_by_2652664_without_widening_batch(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-t3-crossbatch-") as tmp:
            repo, _ = _init_repo(Path(tmp))
            _ok(repo, "checkout", "-b", "release/2026-12-16")
            (repo / "c0.txt").write_text("c0\n", encoding="utf-8")
            _ok(repo, "add", "c0.txt")
            _ok(repo, "commit", "-m", "chore(ci): bare commit without PR")
            c0 = _ok(repo, "rev-parse", "HEAD")

            (repo / "c1.txt").write_text("c1\n", encoding="utf-8")
            _ok(repo, "add", "c1.txt")
            _ok(repo, "commit", "-m", "feat: normal (#4101)")
            c1 = _ok(repo, "rev-parse", "HEAD")

            (repo / "c2.txt").write_text("c2\n", encoding="utf-8")
            _ok(repo, "add", "c2.txt")
            _ok(repo, "commit", "-m", f"chore(audit): attest (#4187)\n\n{_attestation_block([c0])}")
            c2 = _ok(repo, "rev-parse", "HEAD")

            meta_map = {
                4101: {
                    "number": 4101, "state": "MERGED", "mergedAt": "2026-12-16T00:00:00Z",
                    "baseRefName": "release/2026-12-16", "mergeCommit": {"oid": c1},
                    "labels": [], "comments": [],
                },
                4187: {
                    "number": 4187, "state": "MERGED", "mergedAt": "2026-12-16T00:01:00Z",
                    "baseRefName": "release/2026-12-16", "mergeCommit": {"oid": c2},
                    "labels": [], "comments": [],
                },
            }
            v_out, u_out = audit_integrated_commits(
                [{"sha": c0, "subject": "chore(ci): bare commit without PR"}, {"sha": c1, "subject": "feat: normal (#4101)"}],
                fetch_pr_meta=lambda n: meta_map[n],
                verify_evidence=lambda m: (True, "ok"),
                repo_dir=str(repo),
                integration_branch="release/2026-12-16",
                tail_commit_shas=[c2],
                resolve_pr_number=lambda _: None,
            )
            self.assertEqual(u_out, [])
            self.assertEqual([x["commit"]["sha"] for x in v_out], [c0, c1])


    def test_commit_message_supersedes_text_is_never_evidence(self) -> None:
        """Forgeable commit-message text (trailer, prefixed trailer, HTML marker) yields no refs."""
        target = "a" * 40
        head = "b" * 40
        messages = (
            f"fix: claim supersede\n\nSupersedes-Commit: {target}",
            f"fix: claim supersede\n\nAimba-Supersedes-Commit: {target}",
            f"fix: claim supersede\n\n<!-- aimba-supersedes-commit: {target} -->",
        )
        evidence_variants = (
            {},
            {"pr_meta": {"number": 7300, "headRefOid": head}},
            {
                "pr_meta": {"number": 7300, "headRefOid": head},
                "review_evidence": {"verified_head_sha": head, "verified_via": "ci_gate"},
            },
        )
        for message in messages:
            for extra in evidence_variants:
                item = {"commit": {"sha": head, "message": message}, "pr_number": 7300, **extra}
                self.assertEqual(
                    rtgu._extract_superseded_commit_refs(item), (), f"{message!r} {extra!r}",
                )
        # The un-forgeable channel: review_evidence.supersedes_commits.
        self.assertEqual(
            rtgu._extract_superseded_commit_refs({
                "commit": {"sha": head, "message": "fix: claim supersede"},
                "pr_number": 7300,
                "pr_meta": {"number": 7300, "headRefOid": head},
                "review_evidence": {
                    "verified_head_sha": head, "verified_via": "ci_gate", "supersedes_commits": [target],
                },
            }),
            (target,),
        )
        # The other un-forgeable channel: the digest+head-bound PR body, never the commit message.
        body = f"fix: claim supersede\n\n<!-- aimba-supersedes-commit: {target} -->"
        digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
        self.assertEqual(
            rtgu._extract_superseded_commit_refs({
                "commit": {"sha": head, "message": "fix: claim supersede"},
                "pr_number": 7300,
                "pr_meta": {"number": 7300, "headRefOid": head, "body": body},
                "review_evidence": {
                    "verified_pr_body_sha256": digest,
                    "verified_head_sha": head,
                    "verified_via": "ci_gate",
                },
            }),
            (target,),
        )

    def test_verified_pr_body_unprefixed_supersedes_requires_non_retroactive_evidence(self) -> None:
        target = "a" * 40
        head = "b" * 40
        body = f"fix: claim supersede\n\nSupersedes-Commit: {target}"
        digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
        base_item = {
            "commit": {"sha": head, "message": "fix: claim supersede"},
            "pr_number": 7301,
            "pr_meta": {"number": 7301, "headRefOid": head, "body": body},
        }
        # A retroactively attested PR body may not smuggle in an unprefixed trailer.
        self.assertEqual(
            rtgu._extract_superseded_commit_refs({
                **base_item,
                "review_evidence": {
                    "verified_pr_body_sha256": digest,
                    "verified_head_sha": head,
                    "verified_via": "retroactive_attestation",
                },
            }),
            (),
        )
        # The same body is authoritative when the evidence is non-retroactive.
        self.assertEqual(
            rtgu._extract_superseded_commit_refs({
                **base_item,
                "review_evidence": {
                    "verified_pr_body_sha256": digest,
                    "verified_head_sha": head,
                    "verified_via": "ci_gate",
                },
            }),
            (target,),
        )
        # Retroactive attestation never yields supersedes refs, marker or not.
        marker_body = f"fix\n\n<!-- aimba-supersedes-commit: {target} -->"
        marker_digest = hashlib.sha256(marker_body.encode("utf-8")).hexdigest()
        self.assertEqual(
            rtgu._extract_superseded_commit_refs({
                **base_item,
                "pr_meta": {"number": 7301, "headRefOid": head, "body": marker_body},
                "review_evidence": {
                    "verified_pr_body_sha256": marker_digest,
                    "verified_head_sha": head,
                    "verified_via": "retroactive_attestation",
                },
            }),
            (),
        )
        # The explicit marker is authoritative with non-retroactive evidence.
        self.assertEqual(
            rtgu._extract_superseded_commit_refs({
                **base_item,
                "pr_meta": {"number": 7301, "headRefOid": head, "body": marker_body},
                "review_evidence": {
                    "verified_pr_body_sha256": marker_digest,
                    "verified_head_sha": head,
                    "verified_via": "ci_gate",
                },
            }),
            (target,),
        )



class EndToEndP0RegressionTests(unittest.TestCase):
    def _p0_1_fixture(self, tmp: str) -> Dict[str, Any]:
        repo, main_sha = _init_repo(Path(tmp))
        _ok(repo, "checkout", "-b", "release/2026-12-16")
        (repo / "c0.txt").write_text("c0\n", encoding="utf-8")
        _ok(repo, "add", "c0.txt")
        _ok(repo, "commit", "-m", "feat: already replayed (#8100)")
        c0 = _ok(repo, "rev-parse", "HEAD")

        (repo / "a.txt").write_text("a\n", encoding="utf-8")
        _ok(repo, "add", "a.txt")
        _ok(repo, "commit", "-m", "chore: bare ancestor commit A")
        a_sha = _ok(repo, "rev-parse", "HEAD")

        (repo / "b.txt").write_text("b\n", encoding="utf-8")
        _ok(repo, "add", "b.txt")
        _ok(repo, "commit", "-m", f"chore(convergence): attest A (#8102)\n\n{_attestation_block([a_sha])}")
        b_sha = _ok(repo, "rev-parse", "HEAD")
        return {
            "repo": repo, "main_sha": main_sha, "c0": c0, "a_sha": a_sha, "b_sha": b_sha,
            "target_ref": "refs/heads/release/2026-12-16",
            "isolated_unverified": [
                {
                    "commit": {"sha": a_sha, "subject": "feat: isolated ancestor A (#8101)"},
                    "pr_number": 8101,
                    "pr_meta": {"number": 8101, "labels": [], "comments": []},
                    "reason": "missing CI check",
                },
            ],
            "initial_verified": [
                {
                    "commit": {"sha": b_sha, "subject": "chore(convergence): attest A (#8102)"},
                    "pr_number": 8102,
                    "pr_meta": {
                        "number": 8102,
                        "state": "MERGED",
                        "mergedAt": "2026-12-16T00:00:00Z",
                        "mergeCommit": {"oid": b_sha},
                    },
                }
            ],
            "raw_commit_shas": [c0, a_sha, b_sha],
            "already_replayed_shas": {c0},
            "commit_shas": [a_sha, b_sha],
        }

    def test_p0_1_resolver_does_not_refilter_unfiltered_unverified_sets(self) -> None:
        """#365 contract: the resolver consumes caller-filtered sets verbatim; unfiltered blocks."""
        from scripts.ci._release_train_attested_replay import (
            prepare_staging_attested_batch,
            resolve_staging_integration_ref,
        )

        with tempfile.TemporaryDirectory(prefix="art-p0-1-resolver-") as tmp:
            fixture = self._p0_1_fixture(tmp)
            repo, a_sha, b_sha = fixture["repo"], fixture["a_sha"], fixture["b_sha"]
            prepared_verified = prepare_staging_attested_batch(
                fixture["initial_verified"],
                fixture["raw_commit_shas"],
                fixture["already_replayed_shas"],
                lambda _shas: ([], []),
                [],
                {},
                isolated_unverified=fixture["isolated_unverified"],
                repo_dir=str(repo),
            )
            self.assertEqual([item["commit"]["sha"] for item in prepared_verified], [a_sha, b_sha])

            bridge_state: Dict[str, Any] = {}
            staging_integration_ref = resolve_staging_integration_ref(
                lambda args: _run_git(repo, args),
                fixture["main_sha"],
                fixture["target_ref"],
                prepared_verified=prepared_verified,
                commit_shas=fixture["commit_shas"],
                commit_shas_count=len(fixture["commit_shas"]),
                already_replayed_shas=fixture["already_replayed_shas"],
                isolated_unverified=list(fixture["isolated_unverified"]),
                unverified_integrated=[],
                bridge_state=bridge_state,
            )
            self.assertIsNone(staging_integration_ref)
            self.assertIs(bridge_state.get("skipped_bridge"), True)
            self.assertEqual(bridge_state.get("skip_reason"), "unverified_commits_present")

    def test_p0_1_selection_filters_promoted_isolated_records_before_bridge(self) -> None:
        """Selection filters the promoted isolated record once, then the resolver bridges."""
        from scripts.ci._release_train_attested_replay import prepare_staging_attested_batch
        from scripts.ci.release_train_selection import _initialize_and_top_up_staging_branch

        with tempfile.TemporaryDirectory(prefix="art-p0-1-selection-") as tmp:
            fixture = self._p0_1_fixture(tmp)
            repo, a_sha, b_sha = fixture["repo"], fixture["a_sha"], fixture["b_sha"]
            prepared_verified = prepare_staging_attested_batch(
                fixture["initial_verified"],
                fixture["raw_commit_shas"],
                fixture["already_replayed_shas"],
                lambda _shas: ([], []),
                [],
                {},
                isolated_unverified=fixture["isolated_unverified"],
                repo_dir=str(repo),
            )
            self.assertEqual([item["commit"]["sha"] for item in prepared_verified], [a_sha, b_sha])

            captured: Dict[str, Any] = {}

            def init_fn(staging_branch: str, msha: str, verified: Any, run_git: Any, **kwargs: Any) -> Any:
                captured["integration_ref"] = kwargs.get("integration_ref")
                captured["has_unverified"] = kwargs.get("has_unverified")
                captured["verified"] = [item["commit"]["sha"] for item in verified]
                return msha, [], []

            bridge_state: Dict[str, Any] = {}
            remaining_isolated: List[Any] = ["sentinel"]
            _initialize_and_top_up_staging_branch(
                object(), str(repo), fixture["main_sha"], "release/2026-12-16", "staging-p0-1",
                fixture["target_ref"], cut_sha=None, partial_batch=False,
                raw_commit_shas=fixture["raw_commit_shas"],
                already_replayed_shas=fixture["already_replayed_shas"],
                commit_shas=fixture["commit_shas"], commit_shas_count=len(fixture["commit_shas"]),
                verified_integrated=[dict(item) for item in fixture["initial_verified"]],
                unverified_integrated=[],
                isolated_unverified=[dict(item) for item in fixture["isolated_unverified"]],
                effective_max=0, isolate_unverified=True, ejected=[], batch_state={},
                run_audit_fn=lambda _shas: ([], []),
                initialize_staging_branch_fn=init_fn,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
                remaining_isolated_out=remaining_isolated, bridge_state=bridge_state,
            )
            # The bridge target reaches staging as an immutable commit SHA, not the branch name.
            self.assertEqual(captured["integration_ref"], _ok(repo, "rev-parse", fixture["target_ref"]))
            self.assertEqual(captured["verified"], [a_sha, b_sha])
            self.assertFalse(captured["has_unverified"])
            self.assertEqual(remaining_isolated, [])
            self.assertIs(bridge_state.get("skipped_bridge"), False)
            self.assertIsNone(bridge_state.get("skip_reason"))


    def test_p0_3_e2e_audit_and_replay_does_not_eject_retroactively_promoted_ancestor_pr(self) -> None:
        from unittest import mock
        from scripts.ci import release_train as rt
        from scripts.ci.release_train_integration import (
            audit_integrated_commits,
            fetch_release_branch,
            initialize_staging_branch,
        )
        from scripts.ci.release_train_selection import audit_and_replay_integration_branch

        today = "release/2026-12-16"
        staging = "release-staging/2026-12-16"
        with tempfile.TemporaryDirectory(prefix="art-p0-3-eject-order-") as tmp:
            root = Path(tmp)
            bare = root / "origin.git"
            bare.mkdir()
            _ok(bare, "init", "--bare", "-b", "main")

            work, main_sha = _init_repo(root)
            _ok(work, "remote", "add", "origin", str(bare))
            _ok(work, "push", "-u", "origin", "main")

            _ok(work, "checkout", "-b", today, main_sha)
            (work / "a.txt").write_text("ancestor-a\n", encoding="utf-8")
            _ok(work, "add", "a.txt")
            _ok(work, "commit", "-m", "feat: unverified ancestor A (#8201)")
            a_sha = _ok(work, "rev-parse", "HEAD")

            (work / "u.txt").write_text("unverified-u\n", encoding="utf-8")
            _ok(work, "add", "u.txt")
            _ok(work, "commit", "-m", "feat: truly unverified U (#8203)")
            u_sha = _ok(work, "rev-parse", "HEAD")

            (work / "c0.txt").write_text("verified-c0\n", encoding="utf-8")
            _ok(work, "add", "c0.txt")
            _ok(work, "commit", "-m", "feat: normal verified C0 (#8200)")
            c0_sha = _ok(work, "rev-parse", "HEAD")

            attest_body = _attestation_block([a_sha], reason="audited ancestor A")
            (work / "b.txt").write_text("attestor-b\n", encoding="utf-8")
            _ok(work, "add", "b.txt")
            _ok(work, "commit", "-m", f"chore(convergence): attest A (#8202)\n\n{attest_body}")
            b_sha = _ok(work, "rev-parse", "HEAD")

            _ok(work, "push", "origin", today)
            _ok(work, "checkout", "main")

            def _mk_meta(num: int, sha: str, title: str, body: str = "", *, issue_num: Optional[int] = None) -> Dict[str, Any]:
                return {
                    "number": num,
                    "title": title,
                    "body": body,
                    "state": "MERGED",
                    "baseRefName": today,
                    "headRefOid": sha,
                    "mergeCommit": {"oid": sha},
                    "mergedAt": "2026-12-16T00:00:00Z",
                    "labels": [],
                    "comments": [],
                    "reviews": [],
                    "closingIssuesReferences": [
                        {"number": issue_num if issue_num is not None else (9000 + num), "repository": {"nameWithOwner": "oahcom/AiMemoryBrainArchitecture"}}
                    ],
                }

            pr_meta = {
                8200: _mk_meta(8200, c0_sha, "feat: normal verified C0"),
                8201: _mk_meta(8201, a_sha, "feat: unverified ancestor A"),
                8202: _mk_meta(8202, b_sha, "chore(convergence): attest A", body=attest_body),
                8203: _mk_meta(8203, u_sha, "feat: truly unverified U"),
            }

            class _RecordingGH:
                def __init__(self) -> None:
                    self.ejected_calls: List[Tuple[int, str, bool]] = []

                def _run(self, cmd: Sequence[str], cwd: str | None = None) -> str:
                    proc = subprocess.run(list(cmd), cwd=cwd or str(work), capture_output=True, text=True, check=False)
                    if proc.returncode != 0:
                        raise RuntimeError(f"cmd {cmd} failed: {proc.stderr or proc.stdout}")
                    return proc.stdout

                def _git_remote(self, args: Sequence[str], cwd: str | None = None) -> str:
                    return self._run(["git", *args], cwd=cwd)

                def get_pr_metadata_for_integration_audit(self, pr_num: int) -> Optional[Dict[str, Any]]:
                    return pr_meta.get(pr_num)

                def verify_issue_exists(self, _issue_number: int) -> Tuple[bool, str]:
                    return (True, "ok")

                def eject_pr(self, pr_num: int, reason: str, *, is_integrated: bool = False) -> None:
                    self.ejected_calls.append((int(pr_num), reason, is_integrated))

            gh = _RecordingGH()
            ejected: List[Dict[str, Any]] = []

            with mock.patch(
                "release_train_evidence.verify_rebased_review_evidence",
                side_effect=lambda *_a, **kw: (
                    (True, "ok", "exact")
                    if int(kw.get("pr_number") or 0) in (8200, 8202)
                    else (False, "missing CI check", "none")
                ),
            ):
                base_sha, prs = audit_and_replay_integration_branch(
                    gh,
                    "oahcom/AiMemoryBrainArchitecture",
                    str(work),
                    main_sha,
                    today,
                    staging,
                    ("rt-gates",),
                    timeout_per_pr=60,
                    integration_sess_verifier=None,
                    ejected=ejected,
                    push_staging_fn=lambda: None,
                    fetch_release_branch_fn=fetch_release_branch,
                    audit_integrated_commits_fn=audit_integrated_commits,
                    invoke_audit_fn=rt._invoke_audit_integrated_commits,
                    emit_diagnostics_fn=lambda *_a, **_kw: {},
                    initialize_staging_branch_fn=initialize_staging_branch,
                    eject_replay_failures_fn=lambda *_a, **_kw: None,
                    resolve_pr_number_by_commit_sha_fn=lambda *_a, **_kw: None,
                    wait_for_checks_fn=lambda *_a, **_kw: (True, []),
                    max_commits=0,
                    isolate_unverified=True,
                    defer_ci_to_promotion=True,
                )

            ejected_pr_numbers = [call[0] for call in gh.ejected_calls]
            self.assertNotIn(8201, ejected_pr_numbers, f"promoted ancestor PR #8201 was wrongly ejected: {gh.ejected_calls}")
            self.assertIn(8203, ejected_pr_numbers, f"genuinely unverified PR #8203 must still be ejected: {gh.ejected_calls}")
            self.assertIn(8201, [p.number for p in prs])
            self.assertIn(8202, [p.number for p in prs])
            staged_files = set(_ok(work, "ls-tree", "-r", "--name-only", base_sha).splitlines())
            self.assertIn("a.txt", staged_files)
            self.assertIn("b.txt", staged_files)
            self.assertNotIn("u.txt", staged_files)



if __name__ == "__main__":
    unittest.main()

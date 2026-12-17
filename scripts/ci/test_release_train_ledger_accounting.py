"""Accounting-ledger regression tests: tail rows, structural skips, bridge target and PR identity."""
from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List

from scripts.ci._release_train_attested_replay import (
    _ejected_identity,
    _record_identity,
    _scan_tail_verified,
    resolve_staging_integration_ref,
    split_blocked_attestor_ledger,
    split_structural_skips,
)
from scripts.ci._release_train_attestation_helpers import apply_retroactive_pr_attestations
from scripts.ci.release_train_integration import (
    _append_blocked_attestors_as_unverified,
    _zero_diff_bridge_release_parent,
    audit_integrated_commits,
)
from scripts.ci.release_train_common import IntegrationLookupCache
from scripts.ci.release_train_selection_replay import (
    IntegrationAuditBlockedError,
    _collect_raw_integration_commits,
    _record_top_up_unverified,
    _slice_and_verify_batch_prefix,
    _top_up_replayed_slots,
)


def _run_git(repo: Path, args: List[str] | tuple[str, ...]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args], cwd=str(repo), capture_output=True, text=True, check=False,
    )


def _ok(repo: Path, *args: str) -> str:
    proc = _run_git(repo, args)
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr or proc.stdout}")
    return proc.stdout.strip()


def _commit(repo: Path, files: Dict[str, str], message: str) -> str:
    for rel, content in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    _ok(repo, "add", "-A")
    _ok(repo, "-c", "user.name=test", "-c", "user.email=test@local", "commit", "-m", message)
    return _ok(repo, "rev-parse", "HEAD")


def _init_repo(tmp: Path) -> Path:
    repo = tmp / "repo"
    repo.mkdir()
    _ok(repo, "init", "-b", "main")
    _ok(repo, "config", "user.name", "test")
    _ok(repo, "config", "user.email", "test@local")
    (repo / "base.txt").write_text("base\n", encoding="utf-8")
    _ok(repo, "add", ".")
    _ok(repo, "commit", "-m", "chore: base")
    return repo


def _attestation_block(shas: List[str]) -> str:
    payload = {"version": 1, "attested_commits": shas, "reason": "audited"}
    return f"<!-- aimba-retroactive-attestation: {json.dumps(payload)} -->"


def _meta(number: int, sha: str, *, labels: List[Dict[str, str]] | None = None) -> Dict[str, Any]:
    return {
        "number": number, "state": "MERGED", "mergedAt": "2026-12-16T00:00:00Z",
        "baseRefName": "release/2026-12-16", "mergeCommit": {"oid": sha},
        "labels": labels or [], "comments": [],
    }


class TailBlockedLedgerTests(unittest.TestCase):
    """P0-1: tail-scan rows are not part of this batch's audited commit count."""

    def test_tail_blocked_attestor_rows_stay_out_of_main_batch_ledger(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-p01-tail-") as tmp:
            repo = _init_repo(Path(tmp))
            _ok(repo, "checkout", "-b", "release/2026-12-16")
            c0 = _commit(repo, {"a.txt": "a\n"}, "feat: change one (#7100)")
            c1 = _commit(
                repo, {"b.txt": "b\n"},
                "chore(audit): attest earlier commit (#7200)\n\n" + _attestation_block([c0]),
            )
            metas = {
                7100: _meta(7100, c0),
                7200: _meta(7200, c1, labels=[{"name": "release-ejected"}]),
            }

            def verify_evidence(meta: Any) -> tuple[bool, str]:
                if isinstance(meta, dict) and meta.get("number") == 7100:
                    return False, "evidence rejected"
                return True, "ok"

            tail_ledger: List[Dict[str, Any]] = []
            verified, unverified = audit_integrated_commits(
                [{"sha": c0, "subject": "feat: change one (#7100)"}],
                lambda number: metas[number],
                verify_evidence,
                repo_dir=str(repo),
                integration_branch="release/2026-12-16",
                tail_commit_shas=[c1],
                tail_blocked_attestor_ledger=tail_ledger,
            )
            self.assertEqual(verified, [])
            self.assertLessEqual(len(verified) + len(unverified), 1)
            self.assertEqual([rec["commit"]["sha"] for rec in unverified], [c0])
            self.assertNotIn(c1, [rec["commit"]["sha"] for rec in unverified])
            self.assertEqual(len(tail_ledger), 1)
            self.assertEqual(tail_ledger[0]["commit"]["sha"], c1)
            self.assertTrue(tail_ledger[0]["blocked_attestor"])
            self.assertIn("release-ejected", str(tail_ledger[0]["reason"]))

    def test_tail_blocked_attestor_is_never_promoted_into_batch_verified(self) -> None:
        """P0: a tail commit outside the batch is ledger-only, even when a tail attestor covers it."""
        with tempfile.TemporaryDirectory(prefix="art-p01-tail-promote-") as tmp:
            repo = _init_repo(Path(tmp))
            _ok(repo, "checkout", "-b", "release/2026-12-16")
            c0 = _commit(repo, {"a.txt": "a\n"}, "feat: change one (#7100)")
            c1 = _commit(
                repo, {"b.txt": "b\n"},
                "chore(audit): attest earlier commit (#7200)\n\n" + _attestation_block([c0]),
            )
            c2 = _commit(
                repo, {"c.txt": "c\n"},
                "chore(audit): attest both (#7201)\n\n" + _attestation_block([c0, c1]),
            )
            metas = {
                7100: _meta(7100, c0),
                7200: _meta(7200, c1, labels=[{"name": "release-ejected"}]),
                7201: _meta(7201, c2),
            }

            def verify_evidence(meta: Any) -> tuple[bool, str]:
                if isinstance(meta, dict) and meta.get("number") == 7100:
                    return False, "evidence rejected"
                return True, "ok"

            tail_ledger: List[Dict[str, Any]] = []
            verified, unverified = audit_integrated_commits(
                [{"sha": c0, "subject": "feat: change one (#7100)"}],
                lambda number: metas[number],
                verify_evidence,
                repo_dir=str(repo),
                integration_branch="release/2026-12-16",
                tail_commit_shas=[c1, c2],
                tail_blocked_attestor_ledger=tail_ledger,
            )
            verified_shas = [rec["commit"]["sha"] for rec in verified]
            self.assertEqual(verified_shas, [c0])
            self.assertNotIn(c1, verified_shas)
            self.assertEqual(unverified, [])
            self.assertLessEqual(len(verified) + len(unverified), 1)
            self.assertEqual([rec["commit"]["sha"] for rec in tail_ledger], [c1])
            self.assertTrue(tail_ledger[0]["blocked_attestor"])
            self.assertEqual(tail_ledger[0]["reason"], "blocked_attestor:release-ejected")

    def test_blocked_attestor_merge_copies_records_and_keeps_every_reason(self) -> None:
        sha = "a" * 40
        first = {"commit": {"sha": sha}, "pr_number": 7001, "reason": "blocked_attestor:owner-reject-isolation"}
        second = {"commit": {"sha": sha}, "pr_number": 7002, "reason": "blocked_attestor:release-ejected"}
        ledger = _append_blocked_attestors_as_unverified([], [], [first, second])
        self.assertEqual(len(ledger), 1)
        self.assertEqual(
            ledger[0]["reason"],
            "blocked_attestor:owner-reject-isolation; blocked_attestor:release-ejected",
        )
        self.assertEqual(ledger[0]["blocked_attestor_pr_numbers"], [7001, 7002])
        # Inputs must stay untouched: the ledger owns its own copies.
        self.assertNotIn("blocked_attestor", first)
        self.assertEqual(first["reason"], "blocked_attestor:owner-reject-isolation")
        self.assertEqual(second["reason"], "blocked_attestor:release-ejected")


class StructuralSkipTests(unittest.TestCase):
    """P1-1: zero-diff bridge parents are accounted for, and never promoted."""

    def _bridge_repo(self, tmp: Path) -> Dict[str, str]:
        repo = _init_repo(tmp)
        base = _ok(repo, "rev-parse", "HEAD")
        _ok(repo, "checkout", "-b", "release/2026-12-07", base)
        r1 = _commit(repo, {"old.txt": "old\n"}, "feat: earlier release (#100)")
        _ok(repo, "checkout", "main")
        main_sha = _commit(repo, {"hotfix.txt": "h\n"}, "fix: main hotfix")
        _ok(repo, "checkout", "-b", "release/2026-12-16", base)
        _ok(repo, "merge", "--no-ff", "--no-edit", "-m", "chore: bridge earlier release", "release/2026-12-07")
        bridge = _ok(repo, "rev-parse", "HEAD")
        pr = _commit(repo, {"f1.txt": "p1\n"}, "feat: change one (#101)")
        return {"repo": str(repo), "main": main_sha, "bridge": bridge, "pr": pr, "r1": r1}

    def test_zero_diff_bridge_parent_is_accounted_as_structural_skip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-p11-bridge-") as tmp:
            scenario = self._bridge_repo(Path(tmp))
            repo = Path(scenario["repo"])
            metas = {101: _meta(101, scenario["pr"])}
            verified, unverified = audit_integrated_commits(
                [
                    {"sha": scenario["bridge"], "subject": "chore: bridge earlier release"},
                    {"sha": scenario["pr"], "subject": "feat: change one (#101)"},
                ],
                lambda number: metas[number],
                lambda meta: (True, "ok"),
                repo_dir=str(repo),
                integration_branch="release/2026-12-16",
                main_sha=scenario["main"],
                list_earlier_release_bases=lambda: ["release/2026-12-07"],
                verify_ancestor_release_base=lambda base, sha: (True, ""),
            )
            self.assertEqual([rec["commit"]["sha"] for rec in verified], [scenario["pr"]])
            self.assertEqual([rec["commit"]["sha"] for rec in unverified], [scenario["bridge"]])
            skip = unverified[0]
            self.assertEqual(skip["reason"], "zero_diff_bridge_parent:structural_skip")
            self.assertTrue(skip["structural_skip"])
            self.assertEqual(len(verified) + len(unverified), 2)

            actionable, ledger = split_structural_skips([*verified, *unverified])
            self.assertEqual([rec["commit"]["sha"] for rec in actionable], [scenario["pr"]])
            self.assertEqual(len(ledger), 1)

    def test_structural_skip_is_never_promoted_by_attestation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-p11-nopromote-") as tmp:
            scenario = self._bridge_repo(Path(tmp))
            repo = Path(scenario["repo"])
            attestor = _commit(
                repo, {"audit.txt": "a\n"},
                "chore(audit): attest bridge (#900)\n\n" + _attestation_block([scenario["bridge"]]),
            )
            skip_record = {
                "commit": {"sha": scenario["bridge"]},
                "pr_number": None,
                "reason": "zero_diff_bridge_parent:structural_skip",
                "structural_skip": True,
            }
            verified, unverified = apply_retroactive_pr_attestations(
                [{"commit": {"sha": attestor}, "pr_number": 900}],
                [skip_record],
                repo_dir=str(repo),
                commit_order={scenario["bridge"]: 0, attestor: 1},
                append_verified_via_fn=lambda rec, method: None,
            )
            self.assertEqual([rec["commit"]["sha"] for rec in verified], [attestor])
            self.assertEqual([rec["commit"]["sha"] for rec in unverified], [scenario["bridge"]])


class BridgeTargetRefTests(unittest.TestCase):
    """P1-2: the bridge target is an immutable, audited commit SHA."""

    def _repo(self, tmp: Path) -> Dict[str, Any]:
        repo = _init_repo(tmp)
        _ok(repo, "checkout", "-b", "release/2026-12-16")
        a = _commit(repo, {"a.txt": "a\n"}, "feat: a (#1)")
        b = _commit(repo, {"b.txt": "b\n"}, "feat: b (#2)")
        return {"repo": repo, "a": a, "b": b, "ref": "refs/heads/release/2026-12-16"}

    def _resolve(self, repo: Path, ref: str, shas: List[str], state: Dict[str, Any]) -> Any:
        prepared = [{"commit": {"sha": sha}, "pr_number": idx + 1} for idx, sha in enumerate(shas)]
        return resolve_staging_integration_ref(
            lambda args: _run_git(repo, args), _ok(repo, "rev-parse", "main"), ref,
            prepared_verified=prepared,
            commit_shas=shas, commit_shas_count=len(shas),
            already_replayed_shas=set(), isolated_unverified=[], unverified_integrated=[],
            bridge_state=state, expected_target_sha=shas[-1],
        )

    def test_bridge_returns_immutable_sha_for_audited_tip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-p12-ok-") as tmp:
            scenario = self._repo(Path(tmp))
            state: Dict[str, Any] = {}
            resolved = self._resolve(scenario["repo"], scenario["ref"], [scenario["a"], scenario["b"]], state)
            self.assertEqual(resolved, scenario["b"])
            self.assertEqual(resolved, _ok(scenario["repo"], "rev-parse", scenario["ref"]))
            self.assertFalse(state["skipped_bridge"])
            self.assertIsNone(state["skip_reason"])

    def test_bridge_refused_when_target_ref_moved_after_audit(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-p12-moved-") as tmp:
            scenario = self._repo(Path(tmp))
            repo = scenario["repo"]
            audited = [scenario["a"], scenario["b"]]
            _ok(repo, "checkout", "release/2026-12-16")
            _commit(repo, {"c.txt": "c\n"}, "feat: unaudited c (#3)")
            state: Dict[str, Any] = {}
            resolved = self._resolve(repo, scenario["ref"], audited, state)
            self.assertIsNone(resolved)
            self.assertTrue(state["skipped_bridge"])
            self.assertEqual(state["skip_reason"], "target_ref_moved")

    def test_bridge_refused_when_target_ref_unresolvable(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-p12-missing-") as tmp:
            scenario = self._repo(Path(tmp))
            state: Dict[str, Any] = {}
            resolved = self._resolve(
                scenario["repo"], "refs/heads/release/1999-01-01", [scenario["a"], scenario["b"]], state,
            )
            self.assertIsNone(resolved)
            self.assertEqual(state["skip_reason"], "target_ref_unresolvable")


class StructuralBridgeReachabilityTests(unittest.TestCase):
    """P1-4: structural skips only bridge for the DAG-safe full-branch case, and only when the
    reachable history is fully accounted for (no convergence-merge or tip shortcut)."""

    def _scenario(self, tmp: Path) -> Dict[str, Any]:
        repo = _init_repo(tmp)
        _ok(repo, "checkout", "-b", "release/2026-12-09")
        r1 = _commit(repo, {"a.txt": "a\n"}, "feat: a (#1)")
        _ok(repo, "checkout", "main")
        _ok(repo, "checkout", "-b", "release/2026-12-16")
        _ok(repo, "merge", "--no-ff", "--no-commit", "release/2026-12-09")
        _ok(repo, "commit", "--no-edit")
        bridge = _ok(repo, "rev-parse", "HEAD")
        tip = _commit(repo, {"c.txt": "c\n"}, "feat: c (#3)")
        return {"repo": repo, "r1": r1, "bridge": bridge, "tip": tip, "ref": "refs/heads/release/2026-12-16"}

    def _resolve(self, scenario: Dict[str, Any], audited: List[str], *, structural: List[str], full: bool):
        prepared = [{"commit": {"sha": sha}, "pr_number": idx + 1} for idx, sha in enumerate(audited)]
        state: Dict[str, Any] = {}
        resolved = resolve_staging_integration_ref(
            lambda args: _run_git(scenario["repo"], args), _ok(scenario["repo"], "rev-parse", "main"),
            scenario["ref"], prepared_verified=prepared, commit_shas=audited,
            commit_shas_count=len(audited), already_replayed_shas=set(),
            isolated_unverified=[], unverified_integrated=[], bridge_state=state,
            expected_target_sha=scenario["tip"], structural_skip_shas=structural,
            full_branch_fast_forward=full,
        )
        return resolved, state

    def test_bridge_only_branch_with_structural_skip_requires_linear_replay(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-p14-linear-") as tmp:
            scenario = self._scenario(Path(tmp))
            resolved, state = self._resolve(
                scenario, [scenario["r1"], scenario["tip"]], structural=[scenario["bridge"]], full=False,
            )
            self.assertIsNone(resolved)
            self.assertTrue(state["skipped_bridge"])
            self.assertEqual(state["skip_reason"], "structural_skips_require_linear_replay")

    def test_full_branch_dag_safe_bridge_returns_audited_tip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-p14-full-") as tmp:
            scenario = self._scenario(Path(tmp))
            resolved, state = self._resolve(
                scenario, [scenario["r1"], scenario["tip"]], structural=[scenario["bridge"]], full=True,
            )
            self.assertEqual(resolved, scenario["tip"])
            self.assertFalse(state["skipped_bridge"])
            self.assertIsNone(state["skip_reason"])

    def test_unaccounted_reachable_commit_refuses_bridge(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-p14-unaccounted-") as tmp:
            scenario = self._scenario(Path(tmp))
            resolved, state = self._resolve(
                scenario, [scenario["tip"]], structural=[scenario["bridge"]], full=True,
            )
            self.assertIsNone(resolved)
            self.assertTrue(state["skipped_bridge"])
            self.assertEqual(state["skip_reason"], "unaccounted_reachable_commits")


class RecordIdentityTests(unittest.TestCase):
    """P1-3: a malformed non-empty PR number is never folded into the bare-commit identity."""

    def test_malformed_pr_numbers_keep_distinct_identities(self) -> None:
        sha = "a" * 40
        none_identity = _record_identity({"commit": {"sha": sha}, "pr_number": None})
        self.assertEqual(none_identity, (sha, None))
        malformed = [0, False, True, "", [1], {"n": 1}]
        identities = [_record_identity({"commit": {"sha": sha}, "pr_number": value}) for value in malformed]
        for value, identity in zip(malformed, identities):
            self.assertNotEqual(identity, none_identity, f"pr_number={value!r} collapsed onto None")
            self.assertEqual(identity[0], sha)
        self.assertEqual(len(set(identities)), len(malformed))
        # Decimal strings normalize to the same identity as their integer PR number.
        self.assertEqual(
            _record_identity({"commit": {"sha": sha}, "pr_number": "456"}),
            _record_identity({"commit": {"sha": sha}, "pr_number": 456}),
        )
        self.assertEqual(_record_identity({"commit": {"sha": sha}, "pr_number": "456"}), (sha, 456))

    def test_ejection_identity_uses_the_same_normalization(self) -> None:
        sha = "a" * 40
        self.assertEqual(_ejected_identity({"commit": sha, "number": 456}), (sha, 456))
        self.assertEqual(_ejected_identity({"commit": sha, "number": "456"}), (sha, 456))
        self.assertEqual(_ejected_identity({"commit": sha, "number": None}), (sha, None))
        # The ejection ledger writes 0 as its "no PR number" sentinel, so it stays equivalent to
        # None there while _record_identity keeps a malformed 0 distinct.
        self.assertEqual(_ejected_identity({"commit": sha, "number": 0}), (sha, None))
        self.assertNotEqual(_ejected_identity({"commit": sha, "number": ""}), (sha, None))

    def test_bare_prepared_record_does_not_filter_malformed_isolated_record(self) -> None:
        from scripts.ci._release_train_attested_replay import filter_remaining_isolated

        sha = "a" * 40
        prepared = [{"commit": {"sha": sha}, "pr_number": None}]
        isolated = [{"commit": {"sha": sha}, "pr_number": 0, "reason": "evidence"}]
        self.assertEqual(filter_remaining_isolated(isolated, prepared), isolated)
        # A genuinely promoted PR identity still filters its own isolated record.
        self.assertEqual(
            filter_remaining_isolated([{"commit": {"sha": sha}, "pr_number": 456}],
                                      [{"commit": {"sha": sha}, "pr_number": 456}]),
            [],
        )


class TailScanDedupTests(unittest.TestCase):
    """P2-2: blocked-attestor ledger SHAs are not re-audited as tail shas."""

    def test_blocked_ledger_shas_are_excluded_from_tail_scan(self) -> None:
        blocked_sha, isolated_sha = "a" * 40, "b" * 40
        calls: List[List[str]] = []

        def run_audit(shas):
            calls.append(list(shas))
            return [], []

        _scan_tail_verified(
            [], [{"commit": {"sha": isolated_sha}}], [blocked_sha, isolated_sha], set(), run_audit,
            blocked_attestor_ledger=[{"commit": {"sha": blocked_sha}, "blocked_attestor": True}],
        )
        self.assertEqual(calls, [])
        # Without the ledger the blocked commit would be re-audited (the redundant behavior).
        _scan_tail_verified(
            [], [{"commit": {"sha": isolated_sha}}], [blocked_sha, isolated_sha], set(), run_audit,
        )
        self.assertEqual(calls, [[blocked_sha]])


class StructuralSkipDenominatorTests(unittest.TestCase):
    """gap27: zero-diff bridge parents leave the audited denominator but stay in the ledger."""

    def _scenario(self, tmp: Path) -> Dict[str, Any]:
        repo = _init_repo(tmp)
        base = _ok(repo, "rev-parse", "HEAD")
        _ok(repo, "checkout", "-b", "release/2026-12-07", base)
        _commit(repo, {"old.txt": "old\n"}, "feat: earlier release (#100)")
        _ok(repo, "checkout", "main")
        main_sha = _commit(repo, {"hotfix.txt": "h\n"}, "fix: main hotfix")
        _ok(repo, "checkout", "-b", "release/2026-12-16", base)
        _ok(repo, "merge", "--no-ff", "--no-edit", "-m", "chore: bridge earlier release", "release/2026-12-07")
        bridge = _ok(repo, "rev-parse", "HEAD")
        pr = _commit(repo, {"f1.txt": "p1\n"}, "feat: change one (#101)")
        return {"repo": repo, "base": base, "main": main_sha, "bridge": bridge, "pr": pr}

    def _is_bridge(self, scenario: Dict[str, Any]):
        return lambda sha: _zero_diff_bridge_release_parent(
            sha, repo_dir=str(scenario["repo"]), main_sha=scenario["main"],
            integration_branch="release/2026-12-16",
            list_earlier_release_bases=lambda: ["release/2026-12-07"],
            verify_ancestor_release_base=lambda base, rel: (True, ""),
        ) is not None

    def _slice(
        self, scenario: Dict[str, Any], raw: List[str], is_bridge: Any,
        *, effective_max: int = 0, bridge_expanded: bool = False,
    ) -> Dict[str, Any]:
        state: Dict[str, Any] = {}
        commit_shas, partial, cut = _slice_and_verify_batch_prefix(
            None, str(scenario["repo"]), scenario["main"], raw, set(),
            effective_max=effective_max, bridge_expanded=bridge_expanded,
            get_subject=lambda sha: "", get_pr_meta=lambda number: {},
            resolve_pr_num=lambda sha: None, is_bridge=is_bridge, batch_state=state,
        )
        return {"commit_shas": commit_shas, "partial": partial, "cut": cut, "state": state}

    def test_zero_diff_bridge_parent_is_excluded_from_audited_denominator(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-gap27-denominator-") as tmp:
            scenario = self._scenario(Path(tmp))
            is_bridge = self._is_bridge(scenario)
            self.assertTrue(is_bridge(scenario["bridge"]))
            self.assertFalse(is_bridge(scenario["pr"]))
            result = self._slice(scenario, [scenario["bridge"], scenario["pr"]], is_bridge)
            self.assertEqual(result["commit_shas"], [scenario["pr"]])
            self.assertFalse(result["partial"])
            self.assertIsNone(result["cut"])
            state = result["state"]
            self.assertEqual(state["selected_commits"], 1)
            self.assertEqual(state["total_pending_commits"], 2)
            self.assertEqual(state["structural_skip_commits"], 1)
            self.assertEqual(state["structural_skip_shas"], [scenario["bridge"]])
            # 2 pending == 1 audited + 1 structural skip: nothing is dropped silently.
            self.assertEqual(
                state["selected_commits"] + state["structural_skip_commits"],
                state["total_pending_commits"],
            )

    def test_bridge_holds_when_denominator_excludes_structural_skips(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-gap27-bridge-") as tmp:
            scenario = self._scenario(Path(tmp))
            repo = scenario["repo"]
            prepared = [{"commit": {"sha": scenario["pr"]}, "pr_number": 101}]

            def resolve(commit_shas: List[str], count: int, state: Dict[str, Any]) -> Any:
                return resolve_staging_integration_ref(
                    lambda args: _run_git(repo, args), scenario["base"],
                    "refs/heads/release/2026-12-16",
                    prepared_verified=prepared, commit_shas=commit_shas, commit_shas_count=count,
                    already_replayed_shas={"a" * 40}, isolated_unverified=[], unverified_integrated=[],
                    bridge_state=state, expected_target_sha=scenario["pr"],
                )

            state: Dict[str, Any] = {}
            self.assertEqual(resolve([scenario["pr"]], 1, state), scenario["pr"])
            self.assertFalse(state["skipped_bridge"])
            self.assertIsNone(state["skip_reason"])

            # Old denominator: the structural skip is counted but never verified -> no bridge.
            old_state: Dict[str, Any] = {}
            self.assertIsNone(resolve([scenario["bridge"], scenario["pr"]], 2, old_state))
            self.assertTrue(old_state["skipped_bridge"])
            self.assertEqual(old_state["skip_reason"], "batch_rewritten")

    def test_audited_denominator_is_unchanged_without_zero_diff_bridges(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-gap27-nobridge-") as tmp:
            scenario = self._scenario(Path(tmp))
            result = self._slice(scenario, [scenario["pr"]], lambda sha: False)
            self.assertEqual(result["commit_shas"], [scenario["pr"]])
            self.assertEqual(result["state"]["selected_commits"], 1)
            self.assertEqual(result["state"]["total_pending_commits"], 1)
            self.assertEqual(result["state"]["structural_skip_commits"], 0)
            self.assertEqual(result["state"]["structural_skip_shas"], [])

    def _multi_scenario(self, tmp: Path) -> Dict[str, Any]:
        repo = _init_repo(tmp)
        base = _ok(repo, "rev-parse", "HEAD")
        _ok(repo, "checkout", "-b", "release/2026-12-07", base)
        _commit(repo, {"old.txt": "old\n"}, "feat: earlier release (#100)")
        _ok(repo, "checkout", "-b", "release/2026-12-16", base)
        _ok(repo, "merge", "--no-ff", "--no-edit", "-m", "chore: bridge earlier release", "release/2026-12-07")
        bridge = _ok(repo, "rev-parse", "HEAD")
        p1 = _commit(repo, {"f1.txt": "p1\n"}, "feat: change one (#101)")
        p2 = _commit(repo, {"f2.txt": "p2\n"}, "feat: change two (#102)")
        p3 = _commit(repo, {"f3.txt": "p3\n"}, "feat: change three (#103)")
        return {"repo": repo, "base": base, "main": base, "bridge": bridge, "p1": p1, "p2": p2, "p3": p3}

    def test_cap_equal_to_auditable_count_covers_full_batch(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-gap27-cap-equal-") as tmp:
            sc = self._multi_scenario(Path(tmp))
            is_bridge = self._is_bridge(sc)
            raw = [sc["bridge"], sc["p1"], sc["p2"], sc["p3"]]
            result = self._slice(sc, raw, is_bridge, effective_max=3, bridge_expanded=True)
            self.assertFalse(result["partial"])
            self.assertIsNone(result["cut"])
            self.assertEqual(result["commit_shas"], [sc["p1"], sc["p2"], sc["p3"]])
            state = result["state"]
            self.assertEqual(state["selected_commits"], 3)
            self.assertEqual(state["total_pending_commits"], 4)
            self.assertEqual(state["structural_skip_shas"], [sc["bridge"]])

    def test_cut_is_always_auditable_and_scope_limited(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-gap27-cut-auditable-") as tmp:
            sc = self._multi_scenario(Path(tmp))
            is_bridge = self._is_bridge(sc)
            # Bridge at the cap boundary position: the auditable prefix is [p1, p2] (cap 2) and the
            # cut is p2, never the bridge.
            raw = [sc["p1"], sc["p2"], sc["bridge"], sc["p3"]]
            result = self._slice(sc, raw, is_bridge, effective_max=2, bridge_expanded=True)
            self.assertTrue(result["partial"])
            self.assertEqual(result["cut"], sc["p2"])
            self.assertNotIn(result["cut"], [sc["bridge"]])
            self.assertEqual(result["commit_shas"], [sc["p1"], sc["p2"]])
            state = result["state"]
            self.assertEqual(state["selected_commits"], 2)
            self.assertEqual(state["total_pending_commits"], 4)
            # The bridge sits after the cut: it belongs to a later batch and must not leak in.
            # The empty scope is recorded explicitly (single source of truth), never popped.
            self.assertEqual(state["structural_skip_shas"], [])
            self.assertEqual(state["structural_skip_commits"], 0)

    def test_bridge_before_cut_is_recorded_in_scope(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-gap27-cut-scope-") as tmp:
            sc = self._multi_scenario(Path(tmp))
            is_bridge = self._is_bridge(sc)
            raw = [sc["bridge"], sc["p1"], sc["p2"], sc["p3"]]
            result = self._slice(sc, raw, is_bridge, effective_max=2, bridge_expanded=True)
            self.assertTrue(result["partial"])
            self.assertEqual(result["cut"], sc["p2"])
            self.assertEqual(result["commit_shas"], [sc["p1"], sc["p2"]])
            self.assertEqual(result["state"]["structural_skip_shas"], [sc["bridge"]])
            self.assertNotIn(sc["p3"], result["commit_shas"])

    def test_all_bridge_batch_has_no_auditable_commits(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-gap27-all-bridge-") as tmp:
            sc = self._multi_scenario(Path(tmp))
            is_bridge = self._is_bridge(sc)
            result = self._slice(sc, [sc["bridge"]], is_bridge, effective_max=2, bridge_expanded=True)
            self.assertFalse(result["partial"])
            self.assertIsNone(result["cut"])
            self.assertEqual(result["commit_shas"], [])
            self.assertEqual(result["state"]["structural_skip_shas"], [sc["bridge"]])
            self.assertEqual(result["state"]["selected_commits"], 0)


class NestedBridgeExpansionTests(unittest.TestCase):
    """Gemini P0-1: nested zero-diff bridges must have their whole carried history expanded."""

    def _nested_repo(self, tmp: Path) -> Dict[str, Any]:
        repo = _init_repo(tmp)
        base = _ok(repo, "rev-parse", "HEAD")
        _ok(repo, "checkout", "-b", "release/2026-12-06", base)
        inner = _commit(repo, {"oldest.txt": "x\n"}, "feat: unaudited inner (#90)")
        _ok(repo, "checkout", "-b", "release/2026-12-07", base)
        _ok(repo, "merge", "--no-ff", "--no-edit", "-m", "chore: bridge 12-06 into 12-07", "release/2026-12-06")
        inner_bridge = _ok(repo, "rev-parse", "HEAD")
        mid = _commit(repo, {"mid.txt": "m\n"}, "feat: mid (#91)")
        _ok(repo, "checkout", "-b", "release/2026-12-16", base)
        _ok(repo, "merge", "--no-ff", "--no-edit", "-m", "chore: bridge 12-07 into 12-16", "release/2026-12-07")
        outer_bridge = _ok(repo, "rev-parse", "HEAD")
        tip = _commit(repo, {"new.txt": "n\n"}, "feat: tip (#200)")
        return {
            "repo": repo, "main": base, "inner": inner, "inner_bridge": inner_bridge,
            "mid": mid, "outer_bridge": outer_bridge, "tip": tip,
        }

    def test_nested_bridge_carries_inner_history_into_audited_raw(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-gap27-nested-") as tmp:
            sc = self._nested_repo(Path(tmp))
            repo = sc["repo"]

            class _GH:
                def _run(self, args: List[str], cwd: str | None = None) -> str:
                    proc = subprocess.run(args, cwd=cwd, capture_output=True, text=True)
                    if proc.returncode != 0:
                        raise RuntimeError(proc.stderr)
                    return proc.stdout

            class _Base:
                def list_earlier_release_bases(self) -> List[str]:
                    return ["release/2026-12-06", "release/2026-12-07"]

                def verify_ancestor_release_base(self, branch: str, sha: str) -> tuple[bool, str]:
                    return True, ""

            cache = IntegrationLookupCache()
            raw, expanded = _collect_raw_integration_commits(
                _GH(), str(repo), sc["main"], "release/2026-12-16",
                "refs/heads/release/2026-12-16", cache, _Base(),
            )
            self.assertTrue(expanded)
            # Every carried commit of the nested bridge is present in raw.
            self.assertEqual(
                set(raw),
                {sc["inner"], sc["inner_bridge"], sc["mid"], sc["outer_bridge"], sc["tip"]},
            )
            is_bridge = lambda sha: cache.is_zero_diff_bridge(sha, lambda: False)
            self.assertFalse(is_bridge(sc["inner"]))
            self.assertTrue(is_bridge(sc["inner_bridge"]))
            self.assertFalse(is_bridge(sc["mid"]))
            self.assertTrue(is_bridge(sc["outer_bridge"]))
            # The audited sequence keeps the inner unaudited commit; only the two bridges are skips.
            state: Dict[str, Any] = {}
            commit_shas, partial, cut = _slice_and_verify_batch_prefix(
                None, str(repo), sc["main"], raw, set(),
                effective_max=0, bridge_expanded=False,
                get_subject=lambda sha: "", get_pr_meta=lambda number: {},
                resolve_pr_num=lambda sha: None, is_bridge=is_bridge, batch_state=state,
            )
            self.assertFalse(partial)
            self.assertIsNone(cut)
            self.assertEqual(commit_shas, [sc["inner"], sc["mid"], sc["tip"]])
            self.assertEqual(state["structural_skip_shas"], [sc["inner_bridge"], sc["outer_bridge"]])
            self.assertEqual(len(commit_shas) + state["structural_skip_commits"], len(raw))


class TopUpStructuralSkipTests(unittest.TestCase):
    """Gemini P1: top-up scans and ejections never consume structural skips."""

    def test_record_top_up_unverified_ignores_structural_skip_rows(self) -> None:
        ejections: List[Dict[str, Any]] = []
        ejected: List[Dict[str, Any]] = []
        handled = _record_top_up_unverified(
            [{
                "commit": {"sha": "b" * 40}, "pr_number": None,
                "reason": "zero_diff_bridge_parent:structural_skip", "structural_skip": True,
            }],
            isolate_unverified=False, replay_ejections=ejections, ejected=ejected,
        )
        self.assertFalse(handled)
        self.assertEqual(ejections, [])
        self.assertEqual(ejected, [])

    def test_record_top_up_unverified_ignores_blocked_attestor_rows(self) -> None:
        """P1: blocked-attestor rows are decided upstream and must never become ejections."""
        blocked = {
            "commit": {"sha": "c" * 40}, "pr_number": 7200,
            "reason": "blocked_attestor:release-ejected", "blocked_attestor": True,
        }
        for isolate in (False, True):
            ejections: List[Dict[str, Any]] = []
            ejected: List[Dict[str, Any]] = []
            handled = _record_top_up_unverified(
                [blocked],
                isolate_unverified=isolate, replay_ejections=ejections, ejected=ejected,
            )
            self.assertFalse(handled)
            self.assertEqual(ejections, [])
            self.assertEqual(ejected, [])
        # A real evidence failure next to a blocked row still fails closed when isolation is off.
        with self.assertRaises(IntegrationAuditBlockedError):
            _record_top_up_unverified(
                [blocked, {"commit": {"sha": "d" * 40}, "pr_number": 7300, "reason": "evidence rejected"}],
                isolate_unverified=False, replay_ejections=[], ejected=[],
            )

    def test_top_up_slots_walk_auditable_sequence_only(self) -> None:
        audited_chunks: List[List[str]] = []

        def run_audit(shas: List[str], tail_shas: Any = ()) -> tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
            audited_chunks.append(list(shas))
            return [], []

        bridge = "b" * 40
        p1, p2 = "1" * 40, "2" * 40
        state: Dict[str, Any] = {}
        result = _top_up_replayed_slots(
            None, "/tmp/unused", [p1, bridge, p2], set(), 1, [], [],
            effective_max=2, convergence_ref="refs/remotes/origin/release/2026-12-16",
            run_audit_fn=run_audit,
            run_git=lambda args: subprocess.CompletedProcess(args, 0, "", ""),
            batch_state=state, isolate_unverified=False, ejected=[], is_bridge=lambda sha: sha == bridge,
        )
        self.assertIsNone(result)
        self.assertEqual(audited_chunks, [[p2]])


if __name__ == "__main__":
    unittest.main()

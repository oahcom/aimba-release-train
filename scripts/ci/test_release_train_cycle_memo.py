"""Tests for in-cycle Fail-Closed audit memoization and convergence baseline dedup (Issue #514)."""
from __future__ import annotations

import concurrent.futures
import json
import os
import subprocess
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from scripts.ci import _release_train_attestation_helpers as ah
from scripts.ci import _release_train_attestation_helpers as cm
from scripts.ci import release_train_common as rtc
from scripts.ci import release_train_git_utils as rtgu
from scripts.ci import release_train_integration as rti
from scripts.ci.repo_profile import SyncPrCompliance, ZeroDiffAuditFile


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        check=True,
        env={
            **os.environ,
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.com",
        },
    )
    return proc.stdout.strip()


def _commit(repo: Path, filename: str, content: str, message: str) -> str:
    target = repo / filename
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    _git(repo, "add", filename)
    _git(repo, "commit", "-m", message)
    return _git(repo, "rev-parse", "HEAD")


class _FakeGH:
    def __init__(self, responses: list[object]) -> None:
        self._responses = list(responses)
        self.calls: list[list[str]] = []

    def _run(self, argv: list[str]) -> str:
        self.calls.append(list(argv))
        item = self._responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return str(item)


class CycleAuditMemoUnitTests(unittest.TestCase):
    def test_env_resolution_and_clamping(self) -> None:
        self.assertTrue(cm.resolve_cycle_memo_enabled({}))
        self.assertFalse(cm.resolve_cycle_memo_enabled({"AIMBA_AUDIT_CYCLE_MEMO": "0"}))
        self.assertFalse(cm.resolve_cycle_memo_enabled({"AIMBA_AUDIT_CYCLE_MEMO": "invalid"}))
        # Emergency kill-switch skips invalid MAX_ENTRIES parsing
        disabled = cm.CycleAuditMemo.from_env({"AIMBA_AUDIT_CYCLE_MEMO": "0", "AIMBA_AUDIT_CYCLE_MEMO_MAX_ENTRIES": "10"})
        self.assertFalse(disabled.enabled)
        with self.assertRaises(ValueError):
            cm.resolve_cycle_memo_max_entries({"AIMBA_AUDIT_CYCLE_MEMO_MAX_ENTRIES": "10"})
        with self.assertRaises(ValueError):
            cm.resolve_cycle_memo_max_entries({"AIMBA_AUDIT_CYCLE_MEMO_MAX_ENTRIES": "999999"})
        self.assertEqual(
            cm.resolve_cycle_memo_max_entries({"AIMBA_AUDIT_CYCLE_MEMO_MAX_ENTRIES": "128"}),
            128,
        )

    def test_bounded_entries_and_aliasing_protection(self) -> None:
        memo = cm.CycleAuditMemo(enabled=True, max_entries=64)
        sha_main = "a" * 40
        sha_t = "b" * 40
        for i in range(80):
            s = f"{i:040x}"
            memo.put_commit_message("/tmp/r", s, f"msg-{i}")
        self.assertEqual(memo.stats()["entries"]["commit_message"], 64)

        memo.put_main_mentions("/tmp/r", sha_main, sha_t, [sha_main])
        hit, got = memo.get_main_mentions("/tmp/r", sha_main, sha_t)
        self.assertTrue(hit)
        got.append("c" * 40)
        hit2, got2 = memo.get_main_mentions("/tmp/r", sha_main, sha_t)
        self.assertTrue(hit2)
        self.assertEqual(got2, [sha_main])

        key = ("/tmp/r", "o/r", "release/2026-12-27", sha_main, sha_t, "subj", "")
        memo.put_single_audit(key, [{"commit": {"sha": sha_t}, "nested": [1]}], [], [])
        v1, _, _ = memo.get_single_audit(key)  # type: ignore[misc]
        v1[0]["nested"].append(2)
        v2, _, _ = memo.get_single_audit(key)  # type: ignore[misc]
        self.assertEqual(v2[0]["nested"], [1])

    def test_disabled_memo_is_noop(self) -> None:
        memo = cm.CycleAuditMemo(enabled=False, max_entries=64)
        sha = "a" * 40
        memo.put_commit_message("/tmp/r", sha, "hello")
        self.assertEqual(memo.get_commit_message("/tmp/r", sha), (False, None))
        self.assertTrue(memo.should_log_once(("k",)))
        self.assertTrue(memo.should_log_once(("k",)))

    def test_thread_safety(self) -> None:
        memo = cm.CycleAuditMemo(enabled=True, max_entries=512)
        def _worker(idx: int) -> None:
            sha = f"{idx:040x}"
            memo.put_commit_message("/tmp/r", sha, f"m-{idx}")
            hit, val = memo.get_commit_message("/tmp/r", sha)
            assert hit and val == f"m-{idx}"
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            list(ex.map(_worker, range(200)))
        self.assertEqual(memo.stats()["entries"]["commit_message"], 200)

    def test_rest_trust_verifier_does_not_cache_errors_or_bad_json(self) -> None:
        memo = cm.CycleAuditMemo(enabled=True, max_entries=64)
        sha = "d" * 40
        sha_untrusted = "e" * 40
        err_404_payload = json.dumps({"message": "Not Found", "status": "404"})
        err_422_payload = json.dumps({"message": "No commit found for SHA", "status": "422"})
        trusted_payload = json.dumps({
            "sha": sha,
            "commit": {"author": {"name": "bot"}},
            "author": {"login": "oahcom"},
            "committer": {"login": "web-flow"},
        })
        untrusted_payload = json.dumps({
            "sha": sha_untrusted,
            "commit": {"author": {"name": "stranger"}},
            "author": {"login": "untrusted-bot"},
            "committer": {"login": "web-flow"},
        })
        gh = _FakeGH([
            RuntimeError("HTTP 502 Bad Gateway"),
            "not-json",
            err_404_payload,
            err_422_payload,
            trusted_payload,
            untrusted_payload,
        ])
        # Exercise the real is_rest_commit_json_trusted implementation (no mock patch).
        verify = rti.make_rest_commit_trust_verifier(gh, "oahcom/AiMemoryBrainArchitecture", cycle_memo=memo)
        with self.assertRaises(RuntimeError):
            verify(sha)
        self.assertFalse(memo.get_rest_commit_trust("oahcom/AiMemoryBrainArchitecture", sha)[0])
        self.assertFalse(verify(sha))  # malformed JSON not cached
        self.assertFalse(memo.get_rest_commit_trust("oahcom/AiMemoryBrainArchitecture", sha)[0])
        self.assertFalse(verify(sha))  # 404 JSON error dict lacking sha/commit not cached
        self.assertFalse(memo.get_rest_commit_trust("oahcom/AiMemoryBrainArchitecture", sha)[0])
        self.assertFalse(verify(sha))  # 422 JSON error dict lacking sha/commit not cached
        self.assertFalse(memo.get_rest_commit_trust("oahcom/AiMemoryBrainArchitecture", sha)[0])
        self.assertTrue(verify(sha))   # valid trusted commit payload caches True
        self.assertTrue(verify(sha))
        self.assertEqual(memo.get_rest_commit_trust("oahcom/AiMemoryBrainArchitecture", sha), (True, True))
        self.assertFalse(verify(sha_untrusted))  # valid untrusted commit payload caches False
        self.assertFalse(verify(sha_untrusted))
        self.assertEqual(memo.get_rest_commit_trust("oahcom/AiMemoryBrainArchitecture", sha_untrusted), (True, False))
        self.assertEqual(len(gh.calls), 6)

    def test_sync_pr_compliance_changes_single_audit_memo_key_without_repr(self) -> None:
        memo = cm.CycleAuditMemo(enabled=True, max_entries=64)
        comp_off = SyncPrCompliance(enabled=False, zero_diff_audit_files=())
        comp_a = SyncPrCompliance(
            enabled=True,
            zero_diff_audit_files=(
                ZeroDiffAuditFile(path_template="docs/audit/a-{main_short}.md", allowed_path_prefix="docs/audit"),
            ),
        )
        comp_diff_tpl = SyncPrCompliance(
            enabled=True,
            zero_diff_audit_files=(
                ZeroDiffAuditFile(path_template="docs/audit/b-{main_short}.md", allowed_path_prefix="docs/audit"),
            ),
        )
        comp_diff_prefix = SyncPrCompliance(
            enabled=True,
            zero_diff_audit_files=(
                ZeroDiffAuditFile(path_template="docs/audit/a-{main_short}.md", allowed_path_prefix="docs"),
            ),
        )
        # Fingerprint must use structured fields, never ZeroDiffAuditFile repr().
        fp_a = ah._compliance_fingerprint(comp_a)
        self.assertNotIn("ZeroDiffAuditFile", fp_a)
        self.assertIn("docs/audit", fp_a)
        self.assertIn("docs/audit/a-{main_short}.md", fp_a)

        def _key(comp: object) -> tuple[str, ...]:
            return ah.build_single_audit_memo_key(
                repo_dir="/tmp/r", repo="o/r", integration_branch="release/2026-12-27",
                main_sha="a" * 40, commit_sha="b" * 40, subject="s", message="body",
                sync_pr_compliance=comp, has_commit_trusted_fn=True, has_ancestor_base_fn=False,
                has_earlier_bases_fn=False, has_prs_for_commit_fn=False, has_resolve_pr_fn=False,
            )

        k_none, k_off = _key(None), _key(comp_off)
        k_a, k_tpl, k_prefix = _key(comp_a), _key(comp_diff_tpl), _key(comp_diff_prefix)
        self.assertEqual(k_none, k_off)
        self.assertEqual(len({k_none, k_a, k_tpl, k_prefix}), 4)

        # Verify changing compliance does not hit stale single_audit memo entry.
        memo.put_single_audit(k_a, [{"commit": {"sha": "b" * 40}, "tag": "a"}], [], [])
        self.assertIsNotNone(memo.get_single_audit(k_a))
        self.assertIsNone(memo.get_single_audit(k_tpl))
        self.assertIsNone(memo.get_single_audit(k_prefix))
        self.assertIsNone(memo.get_single_audit(k_off))

    def test_single_audit_preserves_current_cand_and_separates_callback_flags(self) -> None:
        memo = cm.CycleAuditMemo(enabled=True, max_entries=64)
        k1 = ah.build_single_audit_memo_key(
            repo_dir="/tmp/r", repo="o/r", integration_branch="release/2026-12-27",
            main_sha="a" * 40, commit_sha="b" * 40, subject="s", message="body\n",
            sync_pr_compliance=None, has_commit_trusted_fn=False, has_ancestor_base_fn=False,
            has_earlier_bases_fn=False, has_prs_for_commit_fn=False, has_resolve_pr_fn=False,
        )
        k2 = ah.build_single_audit_memo_key(
            repo_dir="/tmp/r", repo="o/r", integration_branch="release/2026-12-27",
            main_sha="a" * 40, commit_sha="b" * 40, subject="s", message="body",
            sync_pr_compliance=None, has_commit_trusted_fn=False, has_ancestor_base_fn=False,
            has_earlier_bases_fn=False, has_prs_for_commit_fn=False, has_resolve_pr_fn=False,
        )
        k3 = ah.build_single_audit_memo_key(
            repo_dir="/tmp/r", repo="o/r", integration_branch="release/2026-12-27",
            main_sha="a" * 40, commit_sha="b" * 40, subject="s", message="body",
            sync_pr_compliance=None, has_commit_trusted_fn=True, has_ancestor_base_fn=False,
            has_earlier_bases_fn=False, has_prs_for_commit_fn=False, has_resolve_pr_fn=False,
        )
        self.assertEqual(k1, k2)
        self.assertNotEqual(k1, k3)


class CycleAuditMemoRealGitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.td = tempfile.TemporaryDirectory()
        self.repo = Path(self.td.name)
        _git(self.repo, "init", "-b", "main")
        self.base_sha = _commit(self.repo, "a.txt", "v1\n", "base commit")
        _git(self.repo, "checkout", "-b", "release/2026-12-27")
        self.bare_sha = _commit(self.repo, "bare.txt", "bare\n", "bare work commit")
        attest_body = json.dumps({"version": 1, "attested_commits": [self.bare_sha], "reason": "test"})
        self.att_sha = _commit(
            self.repo,
            "att.txt",
            "att\n",
            f"fix(x): blocked attestor (#4186)\n\n<!-- aimba-retroactive-attestation: {attest_body} -->\n",
        )
        _git(self.repo, "checkout", "main")
        self.main_sha = _commit(self.repo, "m.txt", "m\n", f"feat(m): mentions {self.bare_sha} (#5000)")
        self.main_sha_2 = _commit(self.repo, "m2.txt", "m2\n", "feat(m2): second main commit (#5001)")
        _git(self.repo, "checkout", "release/2026-12-27")

    def tearDown(self) -> None:
        self.td.cleanup()

    def test_git_helpers_cache_hits_and_fail_closed_on_nonzero(self) -> None:
        memo = cm.CycleAuditMemo(enabled=True, max_entries=64)
        real_run = subprocess.run
        with mock.patch("scripts.ci._release_train_attestation_helpers.subprocess.run", wraps=real_run) as spy:
            msg1 = ah._read_git_commit_message(str(self.repo), self.att_sha, cycle_memo=memo)
            msg2 = ah._read_git_commit_message(str(self.repo), self.att_sha, cycle_memo=memo)
            self.assertEqual(msg1, msg2)
            self.assertEqual(spy.call_count, 1)

            pid1 = ah._compute_git_patch_id(str(self.repo), self.bare_sha, cycle_memo=memo)
            pid2 = ah._compute_git_patch_id(str(self.repo), self.bare_sha, cycle_memo=memo)
            self.assertIsNotNone(pid1)
            self.assertEqual(pid1, pid2)
            # git show + git patch-id ran once (2 subprocess calls), not twice (4)
            self.assertEqual(spy.call_count, 3)

            m1 = ah._find_main_commits_mentioning_sha(str(self.repo), self.main_sha, self.bare_sha, cycle_memo=memo)
            m2 = ah._find_main_commits_mentioning_sha(str(self.repo), self.main_sha, self.bare_sha, cycle_memo=memo)
            self.assertEqual(m1, [self.main_sha])
            self.assertEqual(m1, m2)
            self.assertEqual(spy.call_count, 4)

            # Moving main_sha invalidates main_mentions key
            m3 = ah._find_main_commits_mentioning_sha(str(self.repo), self.main_sha_2, self.bare_sha, cycle_memo=memo)
            self.assertEqual(m3, [self.main_sha])
            self.assertEqual(spy.call_count, 5)

            self.assertTrue(ah._is_strict_git_ancestor(str(self.repo), self.bare_sha, self.att_sha, cycle_memo=memo))
            self.assertTrue(ah._is_strict_git_ancestor(str(self.repo), self.bare_sha, self.att_sha, cycle_memo=memo))
            self.assertEqual(spy.call_count, 6)

        # Non-zero git exit and abnormal empty git show stdout are NEVER cached
        bad_sha = "f" * 40
        fail_proc = types.SimpleNamespace(returncode=128, stdout="", stderr="fatal: bad object")
        with mock.patch("scripts.ci._release_train_attestation_helpers.subprocess.run", return_value=fail_proc):
            self.assertEqual(ah._find_main_commits_mentioning_sha(str(self.repo), self.main_sha, bad_sha, cycle_memo=memo), [])
            self.assertIsNone(ah._read_git_commit_message(str(self.repo), bad_sha, cycle_memo=memo))
            self.assertIsNone(ah._compute_git_patch_id(str(self.repo), bad_sha, cycle_memo=memo))
        empty_ok = types.SimpleNamespace(returncode=0, stdout="", stderr="")
        with mock.patch("scripts.ci._release_train_attestation_helpers.subprocess.run", return_value=empty_ok):
            self.assertIsNone(ah._compute_git_patch_id(str(self.repo), bad_sha, cycle_memo=memo))
        self.assertFalse(memo.get_main_mentions(str(self.repo), self.main_sha, bad_sha)[0])
        self.assertFalse(memo.get_commit_message(str(self.repo), bad_sha)[0])
        self.assertFalse(memo.get_patch_id(str(self.repo), bad_sha)[0])

    def test_prefetch_commit_messages_populates_memo(self) -> None:
        memo = cm.CycleAuditMemo(enabled=True, max_entries=64)
        stored = memo.prefetch_commit_messages(
            str(self.repo),
            [self.bare_sha, self.att_sha],
            rtc.read_local_commit_messages,
        )
        self.assertEqual(stored, 2)
        hit, msg = memo.get_commit_message(str(self.repo), self.att_sha)
        self.assertTrue(hit)
        self.assertIn("aimba-retroactive-attestation", msg or "")

    def test_maybe_prefetch_tail_messages_with_one_bad_sha_degrades_safely(self) -> None:
        # read_local_commit_messages runs `git show` per <=200-SHA chunk and returns {} on non-zero rc,
        # so one missing SHA drops the entire chunk from prefetch (existing all-or-nothing gap).
        # Verify nothing bad/partial is cached and single-SHA fallback still works correctly.
        memo = cm.CycleAuditMemo(enabled=True, max_entries=64)
        bad_sha = "f" * 40
        direct = rtc.read_local_commit_messages(str(self.repo), [self.bare_sha, bad_sha, self.att_sha])
        self.assertEqual(direct, {})

        ah.maybe_prefetch_tail_messages(
            memo, str(self.repo), [self.bare_sha, bad_sha, self.att_sha], rtc.read_local_commit_messages,
        )
        self.assertEqual(memo.stats()["entries"]["commit_message"], 0)
        self.assertEqual(memo.get_commit_message(str(self.repo), bad_sha), (False, None))

        # Per-commit fallback fetches good SHAs and caches them, while bad_sha stays uncached.
        good_msg = ah._read_git_commit_message(str(self.repo), self.att_sha, cycle_memo=memo)
        self.assertIn("aimba-retroactive-attestation", good_msg or "")
        self.assertTrue(memo.get_commit_message(str(self.repo), self.att_sha)[0])
        self.assertIsNone(ah._read_git_commit_message(str(self.repo), bad_sha, cycle_memo=memo))
        self.assertEqual(memo.get_commit_message(str(self.repo), bad_sha), (False, None))

    def test_audit_integrated_commits_recomputes_when_sync_pr_compliance_changes(self) -> None:
        memo = cm.CycleAuditMemo(enabled=True, max_entries=64)
        comp_a = SyncPrCompliance(
            enabled=True,
            zero_diff_audit_files=(
                ZeroDiffAuditFile(path_template="docs/audit/a-{main_short}.md", allowed_path_prefix="docs/audit"),
            ),
        )
        comp_b = SyncPrCompliance(
            enabled=True,
            zero_diff_audit_files=(
                ZeroDiffAuditFile(path_template="docs/audit/b-{main_short}.md", allowed_path_prefix="docs/audit"),
            ),
        )
        meta_calls = 0

        def _fetch_meta(pr_num: int) -> dict:
            nonlocal meta_calls
            meta_calls += 1
            return {
                "number": pr_num,
                "state": "MERGED",
                "mergedAt": "2026-12-20T00:00:00Z",
                "baseRefName": "release/2026-12-27",
                "headRefOid": "3" * 40,
                "mergeCommit": {"oid": self.att_sha},
                "labels": [],
                "comments": [],
            }

        cand = [{"sha": self.att_sha, "subject": "fix(x): ok (#4186)"}]
        v1, u1 = rti.audit_integrated_commits(
            cand, _fetch_meta, lambda _m: (True, "ok"),
            repo_dir=str(self.repo), integration_branch="release/2026-12-27",
            main_sha=self.main_sha, repo="oahcom/AiMemoryBrainArchitecture",
            sync_pr_compliance=comp_a, cycle_memo=memo,
        )
        v2, u2 = rti.audit_integrated_commits(
            cand, _fetch_meta, lambda _m: (True, "ok"),
            repo_dir=str(self.repo), integration_branch="release/2026-12-27",
            main_sha=self.main_sha, repo="oahcom/AiMemoryBrainArchitecture",
            sync_pr_compliance=comp_b, cycle_memo=memo,
        )
        self.assertEqual((len(v1), u1, len(v2), u2), (1, [], 1, []))
        self.assertEqual(meta_calls, 2)
        self.assertEqual(memo.stats()["entries"]["single_audit"], 2)

    def test_expanding_window_reuses_single_audit_and_updates_retroactive_attribution(self) -> None:
        memo = cm.CycleAuditMemo(enabled=True, max_entries=128)
        meta_calls: dict[int, int] = {}
        ev_calls: dict[int, int] = {}

        def _fetch_meta(pr_num: int) -> dict:
            meta_calls[pr_num] = meta_calls.get(pr_num, 0) + 1
            if pr_num == 4186:
                return {
                    "number": 4186,
                    "state": "MERGED",
                    "mergedAt": "2026-12-20T00:00:00Z",
                    "baseRefName": "release/2026-12-27",
                    "headRefOid": "1" * 40,
                    "mergeCommit": {"oid": self.att_sha},
                    "labels": [{"name": "release-ejected"}],
                    "comments": [],
                }
            return {"number": pr_num}

        def _verify_ev(meta: dict) -> tuple[bool, str]:
            pr_num = int(meta["number"])
            ev_calls[pr_num] = ev_calls.get(pr_num, 0) + 1
            return True, "ok"

        # Window 1: only bare_sha (no blocked attestor yet) -> stays unverified with confirmed_bare_commit
        v1, u1 = rti.audit_integrated_commits(
            [{"sha": self.bare_sha, "subject": "bare work commit"}],
            _fetch_meta,
            _verify_ev,
            repo_dir=str(self.repo),
            fetch_prs_for_commit=lambda _s: [],
            integration_branch="release/2026-12-27",
            main_sha=self.main_sha,
            repo="oahcom/AiMemoryBrainArchitecture",
            cycle_memo=memo,
        )
        self.assertEqual(v1, [])
        self.assertEqual(len(u1), 1)
        self.assertEqual(u1[0]["commit"]["sha"], self.bare_sha)
        self.assertTrue(u1[0].get("confirmed_bare_commit"))

        # Window 2: bare_sha + att_sha (#4186 blocked attestor enters) ->
        # bare_sha MUST be skipped retroactively even though single-audit hit memo!
        v2, u2 = rti.audit_integrated_commits(
            [
                {"sha": self.bare_sha, "subject": "bare work commit"},
                {"sha": self.att_sha, "subject": "fix(x): blocked attestor (#4186)"},
            ],
            _fetch_meta,
            _verify_ev,
            repo_dir=str(self.repo),
            fetch_prs_for_commit=lambda _s: [],
            integration_branch="release/2026-12-27",
            main_sha=self.main_sha,
            repo="oahcom/AiMemoryBrainArchitecture",
            cycle_memo=memo,
        )
        self.assertEqual(v2, [])
        self.assertEqual([r["commit"]["sha"] for r in u2], [self.att_sha])
        self.assertEqual(meta_calls.get(4186), 1)

        # Window 3: repeat same window with extra cand field -> #4186 metadata still fetched ONCE & cand field preserved
        v3, u3 = rti.audit_integrated_commits(
            [
                {"sha": self.bare_sha, "subject": "bare work commit"},
                {"sha": self.att_sha.upper(), "subject": "fix(x): blocked attestor (#4186)", "parents": [self.bare_sha]},
            ],
            _fetch_meta,
            _verify_ev,
            repo_dir=str(self.repo),
            fetch_prs_for_commit=lambda _s: [],
            integration_branch="release/2026-12-27",
            main_sha=self.main_sha,
            repo="oahcom/AiMemoryBrainArchitecture",
            cycle_memo=memo,
        )
        self.assertEqual(v3, [])
        self.assertEqual([r["commit"]["sha"] for r in u3], [self.att_sha.upper()])
        self.assertEqual(u3[0]["commit"].get("parents"), [self.bare_sha])
        self.assertEqual(meta_calls.get(4186), 1)
        self.assertGreaterEqual(memo.stats()["hits"].get("single_audit", 0), 3)
        self.assertGreaterEqual(memo.stats()["hits"].get("ancestor", 0), 1)

    def test_single_audit_does_not_cache_transient_or_metadata_errors(self) -> None:
        memo = cm.CycleAuditMemo(enabled=True, max_entries=64)
        attempts = {"n": 0}

        def _fetch_meta(pr_num: int) -> dict:
            attempts["n"] += 1
            if attempts["n"] == 1:
                raise RuntimeError("temporary github timeout")
            return {
                "number": pr_num,
                "state": "MERGED",
                "mergedAt": "2026-12-20T00:00:00Z",
                "baseRefName": "release/2026-12-27",
                "headRefOid": "2" * 40,
                "mergeCommit": {"oid": self.att_sha},
                "labels": [],
                "comments": [],
            }

        cand = [{"sha": self.att_sha, "subject": "fix(x): ok (#4186)"}]
        v1, u1 = rti.audit_integrated_commits(
            cand, _fetch_meta, lambda _m: (True, "ok"),
            repo_dir=str(self.repo), integration_branch="release/2026-12-27",
            main_sha=self.main_sha, repo="oahcom/AiMemoryBrainArchitecture",
            cycle_memo=memo,
        )
        self.assertEqual(v1, [])
        self.assertEqual(len(u1), 1)
        self.assertTrue(u1[0].get("metadata_validation_error"))

        v2, u2 = rti.audit_integrated_commits(
            cand, _fetch_meta, lambda _m: (True, "ok"),
            repo_dir=str(self.repo), integration_branch="release/2026-12-27",
            main_sha=self.main_sha, repo="oahcom/AiMemoryBrainArchitecture",
            cycle_memo=memo,
        )
        self.assertEqual(len(v2), 1)
        self.assertEqual(u2, [])
        self.assertEqual(attempts["n"], 2)

    def test_convergence_baseline_caches_by_resolved_shas_and_invalidates_on_head_move(self) -> None:
        cache: dict[tuple[str, str], tuple[bool, frozenset[str]]] = {}

        def _run_git(args: list[str]) -> subprocess.CompletedProcess[str]:
            return subprocess.run(["git", *args], cwd=str(self.repo), capture_output=True, text=True, check=False)

        with mock.patch("scripts.ci.release_train_git_utils.merge_tree_conflicts", wraps=rtgu.merge_tree_conflicts) as spy:
            r1 = rtgu._init_convergence_baseline("main", _run_git, baseline_cache=cache)
            r2 = rtgu._init_convergence_baseline("main", _run_git, baseline_cache=cache)
            self.assertEqual(r1, r2)
            self.assertEqual(spy.call_count, 1)

            # Mutating returned conflict set does not pollute cache
            r2[2].add("mutated.txt")
            r3 = rtgu._init_convergence_baseline("main", _run_git, baseline_cache=cache)
            self.assertNotIn("mutated.txt", r3[2])
            self.assertEqual(spy.call_count, 1)

            # Moving HEAD invalidates cache automatically
            _commit(self.repo, "extra.txt", "x\n", "advance head")
            r4 = rtgu._init_convergence_baseline("main", _run_git, baseline_cache=cache)
            self.assertNotEqual(r4[3], r1[3])
            self.assertEqual(spy.call_count, 2)

    def test_matching_replayed_sources_short_circuits_before_git_ancestor_and_prefetches_pool(self) -> None:
        # Build 5 unrelated commits in replayed_pool + 1 real matching attestor commit.
        _git(self.repo, "checkout", "release/2026-12-27")
        unrelated = [
            _commit(self.repo, f"unrel_{i}.txt", f"u{i}\n", f"chore: unrelated {i} (#490{i})")
            for i in range(5)
        ]
        # Matching commit on release with same patch as a commit on main that mentions bare_sha.
        attest_json = json.dumps({"version": 1, "attested_commits": [self.bare_sha], "reason": "short-circuit test"})
        match_msg = f"fix(s): attest bare (#4990)\n\n<!-- aimba-retroactive-attestation: {attest_json} -->\n"
        rel_match = _commit(self.repo, "shared_fix.txt", "fix-payload\n", match_msg)
        _git(self.repo, "checkout", "main")
        main_match = _commit(self.repo, "shared_fix.txt", "fix-payload\n", match_msg)
        _git(self.repo, "checkout", "release/2026-12-27")

        memo = cm.CycleAuditMemo(enabled=True, max_entries=128)
        replayed_pool = [*unrelated, rel_match]
        # End-to-end through audit_integrated_commits with set(replayed_pool) locks in the
        # release_train_integration.py prefetch entry (including set -> tuple conversion).
        e2e_v, e2e_u = rti.audit_integrated_commits(
            [{"sha": self.bare_sha, "subject": "bare work commit"}],
            lambda pr: {"number": pr, "state": "MERGED", "mergedAt": "2026-12-20T00:00:00Z", "baseRefName": "release/2026-12-27", "headRefOid": "4" * 40, "mergeCommit": {"oid": rel_match}, "labels": [], "comments": []},
            lambda _m: (True, "ok"),
            repo_dir=str(self.repo),
            fetch_prs_for_commit=lambda _s: [],
            integration_branch="release/2026-12-27",
            main_sha=main_match,
            already_replayed_shas=set(replayed_pool),
            repo="oahcom/AiMemoryBrainArchitecture",
            cycle_memo=memo,
        )
        self.assertEqual((e2e_v, e2e_u), ([], []))
        self.assertGreaterEqual(memo.stats()["entries"]["commit_message"], len(replayed_pool))

        ancestor_calls: list[tuple[str, str]] = []
        real_anc = ah._is_strict_git_ancestor

        def _spy_anc(repo_dir: str, anc: str, desc: str, *, cycle_memo=None) -> bool:
            ancestor_calls.append((anc, desc))
            return real_anc(repo_dir, anc, desc, cycle_memo=cycle_memo)

        with mock.patch("scripts.ci._release_train_attestation_helpers._is_strict_git_ancestor", side_effect=_spy_anc):
            matched = ah._matching_replayed_sources(
                self.bare_sha, main_match, str(self.repo), replayed_pool, {}, cycle_memo=memo,
            )
        self.assertEqual(matched, [rel_match])
        # Only main_match (initial check) and rel_match (passed in-memory ref_extractor) should invoke git ancestor;
        # the 5 unrelated replayed_pool commits MUST NOT invoke _is_strict_git_ancestor at all.
        checked_descs = [desc for _anc, desc in ancestor_calls]
        self.assertEqual(checked_descs, [main_match, rel_match])
        for u in unrelated:
            self.assertNotIn(u, checked_descs)

    def test_phase0_staging_init_and_stream_wave_reuse_bounded_baseline_cache(self) -> None:
        from scripts.ci import _release_train_integration_sync as rtis

        # Create a real baseline conflict between main and release/2026-12-27 on shared.txt,
        # plus two clean commits on release/2026-12-27 that can replay onto main.
        _git(self.repo, "checkout", "main")
        _commit(self.repo, "shared.txt", "main-side\n", "fix: main hotfix")
        main_head = _git(self.repo, "rev-parse", "HEAD")
        _git(self.repo, "checkout", "release/2026-12-27")
        _commit(self.repo, "shared.txt", "release-side\n", "fix: release side")
        c1 = _commit(self.repo, "w1.txt", "wave1\n", "feat: wave1 (#5101)")
        c2 = _commit(self.repo, "w2.txt", "wave2\n", "feat: wave2 (#5102)")
        rel_tip = _git(self.repo, "rev-parse", "HEAD")

        def _run_git(args: list[str]) -> subprocess.CompletedProcess[str]:
            return subprocess.run(["git", *args], cwd=str(self.repo), capture_output=True, text=True, check=False)

        init_kwargs: dict = {"integration_ref": None, "has_unverified": True}
        rtis.bind_staging_init_kwargs(
            rtis.initialize_staging_branch,
            init_kwargs,
            effective_convergence_ref=rel_tip,
            landed_shas=set(),
            effective_max=10,
            tail_supersedes_provider=lambda _s: (),
            replay_cap_deferred=[],
            raw_commit_shas=[c1, c2],
        )
        self.assertIsInstance(init_kwargs.get("baseline_cache"), dict)
        self.assertIsInstance(init_kwargs.get("baseline_cache_max_entries"), int)

        v1 = [{"commit": {"sha": c1}, "pr_number": 5101}]
        with mock.patch("scripts.ci.release_train_git_utils.merge_tree_conflicts", wraps=rtgu.merge_tree_conflicts) as spy:
            # First initialize_staging_branch computes baseline (rel_tip, main_head) once,
            # plus 1 post-batch check against the new HEAD.
            b1, rep1, ej1 = rtis.initialize_staging_branch("staging-test", main_head, v1, _run_git, **init_kwargs)
            self.assertEqual((len(rep1), ej1), (1, []))
            calls_after_first = spy.call_count
            self.assertGreaterEqual(calls_after_first, 1)
            self.assertEqual(len(init_kwargs["baseline_cache"]), 1)

            # Second initialize_staging_branch (e.g. rollback rebuild from same main_head) hits baseline_cache
            # for (rel_tip, main_head) — does NOT recompute the baseline merge_tree_conflicts!
            # Only the post-batch convergence check runs (delta = calls_after_first - 1).
            b2, rep2, ej2 = rtis.initialize_staging_branch("staging-test", main_head, v1, _run_git, **init_kwargs)
            self.assertEqual((b2, len(rep2), ej2), (b1, 1, []))
            self.assertEqual(spy.call_count - calls_after_first, calls_after_first - 1)

            # Wave 2 via _replay_stream_wave (else branch) on top of b2 (new HEAD != main_head)
            # exercises the real _replay_stream_wave -> replay_verified_commits baseline_cache wiring
            # and computes a fresh entry for (rel_tip, b2) rather than reading stale (rel_tip, main_head).
            ctx = rtis._StreamWaveContext(
                staging_branch="staging-test", main_sha=main_head, convergence_ref=rel_tip,
                effective_max=10, hard_cap=10, already_replayed_shas=set(), isolate_unverified=True,
                run_audit_fn=lambda shas, **_k: ([], []), init_fn=rtis.initialize_staging_branch,
                run_git=_run_git, init_kwargs=init_kwargs, batch_state=None,
                tmpdir=str(self.repo), repo_name="o/r", get_pr_meta=None, resolve_pr_num=None,
            )
            st = rtis._StreamWaveState(
                carry_over=[], blocking_pool=[], attempt_verified=list(v1), replayed=list(rep2),
                replay_ejections=[], ejected=[], replay_cap_deferred=[], landed_shas={c1}, expected_units={},
            )
            new_base, added = rtis._replay_stream_wave(
                ctx, st, b2, [{"commit": {"sha": c2}, "pr_number": 5102}],
            )
            self.assertTrue(added)
            self.assertEqual((len(st.replayed), st.replay_ejections), (2, []))
            self.assertNotEqual(new_base, b2)
            self.assertEqual(len(init_kwargs["baseline_cache"]), 2)
            self.assertIn((rel_tip, b2), init_kwargs["baseline_cache"])

        # Kill-switch AIMBA_AUDIT_CYCLE_MEMO=0 disables baseline_cache binding.
        disabled_kw: dict = {"integration_ref": None, "has_unverified": True}
        with mock.patch.dict(os.environ, {"AIMBA_AUDIT_CYCLE_MEMO": "0"}):
            rtis.bind_staging_init_kwargs(
                rtis.initialize_staging_branch,
                disabled_kw,
                effective_convergence_ref=rel_tip,
                landed_shas=set(),
                effective_max=10,
                tail_supersedes_provider=lambda _s: (),
                replay_cap_deferred=[],
                raw_commit_shas=[c1, c2],
            )
        self.assertIsNone(disabled_kw.get("baseline_cache"))
        self.assertIsNone(disabled_kw.get("baseline_cache_max_entries"))


if __name__ == "__main__":
    unittest.main()

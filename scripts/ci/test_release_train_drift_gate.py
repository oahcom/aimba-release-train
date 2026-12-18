#!/usr/bin/env python3
"""Unit tests for domain-scoped Owner prompts (Issue #35)."""
from __future__ import annotations

import hashlib
import io
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

CI_DIR = Path(__file__).resolve().parent
REPO_ROOT = CI_DIR.parent.parent
if str(CI_DIR) not in sys.path:
    sys.path.insert(0, str(CI_DIR))

import owner_verdict as ra
import owner_scope_roster as osr
import release_train_drift_gate as dg

SHA = "a" * 40


class TestDomainScopedOwnerPrompts(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.config = osr.load_release_owners(CI_DIR / "config" / "release-owners.json")

    def test_module_owners_receive_domain_scoped_files_and_diff_while_chief_keeps_global_view(self) -> None:
        changed = [
            "crates/memory-store/src/lib.rs",
            "crates/memory-compiler/src/pass.rs",
            "crates/bmcp-server/src/handler.rs",
        ]
        diff_stat = "\n".join([
            " crates/memory-store/src/lib.rs      | 12 +++++++++---",
            " crates/memory-compiler/src/pass.rs   | 40 ++++++++++++++++++++++++++++++++++++++++",
            " crates/bmcp-server/src/handler.rs    |  8 +++++---",
            " 3 files changed, 54 insertions(+), 6 deletions(-)",
        ])

        stderr_d = io.StringIO()
        with mock.patch.object(sys, "stderr", stderr_d):
            prompt_d = ra.build_owner_review_prompt(
                REPO_ROOT,
                "D",
                self.config,
                release_branch="release-staging/2026-12-09",
                release_sha=SHA,
                pr_numbers=[101, 102],
                changed_files=changed,
                diff_summary=diff_stat,
                domain_scoped=True,
            )
        changed_d = prompt_d.split("### 变更文件", 1)[1].split("### Diff 摘要", 1)[0]
        diff_d = prompt_d.split("### Diff 摘要", 1)[1].split("### Rmc 仓库只读核查入口", 1)[0]
        self.assertIn("crates/memory-store/src/lib.rs", changed_d)
        self.assertNotIn("crates/memory-compiler/src/pass.rs", changed_d)
        self.assertNotIn("crates/bmcp-server/src/handler.rs", changed_d)
        self.assertIn("Cross-module overview (3 total files)", changed_d)
        self.assertIn("crates/memory-store/src/lib.rs", diff_d)
        self.assertNotIn("crates/memory-compiler/src/pass.rs", diff_d)
        self.assertIn("Global batch total: 3 files changed, 54 insertions(+), 6 deletions(-)", diff_d)
        self.assertIn("#101, #102", prompt_d)

        # Observability log records raw vs scoped file counts and byte sizes
        log_line = [ln for ln in stderr_d.getvalue().splitlines() if "domain prompt scope:" in ln][-1]
        metrics = json.loads(log_line.split("domain prompt scope:", 1)[1].strip())
        self.assertEqual(metrics["owner"], "D")
        self.assertFalse(metrics["is_chief"])
        self.assertEqual(metrics["raw_files"], 3)
        self.assertEqual(metrics["scoped_files"], 1)
        self.assertLess(metrics["scoped_diff_bytes"], metrics["raw_diff_bytes"])
        self.assertEqual(metrics["prompt_sha256"], hashlib.sha256(prompt_d.encode("utf-8")).hexdigest())

        # Chief Owner A retains full global view
        prompt_a = ra.build_owner_review_prompt(
            REPO_ROOT,
            "A",
            self.config,
            release_branch="release-staging/2026-12-09",
            release_sha=SHA,
            pr_numbers=[101, 102],
            changed_files=changed,
            diff_summary=diff_stat,
            domain_scoped=True,
        )
        changed_a = prompt_a.split("### 变更文件", 1)[1].split("### Diff 摘要", 1)[0]
        diff_a = prompt_a.split("### Diff 摘要", 1)[1].split("### Rmc 仓库只读核查入口", 1)[0]
        for path in changed:
            self.assertIn(path, changed_a)
            self.assertIn(path, diff_a)
        self.assertNotIn("Cross-module overview", changed_a)

    def test_domain_scoping_deterministic_sha256_and_empty_domain_fail_closed(self) -> None:
        changed = ["crates/memory-store/src/lib.rs", "crates/bmcp-server/src/handler.rs"]
        diff_stat = " crates/memory-store/src/lib.rs | 5 +++++\n 1 file changed, 5 insertions(+)"
        p1 = ra.build_owner_review_prompt(
            REPO_ROOT, "D", self.config,
            release_branch="release-staging/2026-12-09", release_sha=SHA,
            pr_numbers=[201], changed_files=changed, diff_summary=diff_stat, domain_scoped=True,
        )
        p2 = ra.build_owner_review_prompt(
            REPO_ROOT, "D", self.config,
            release_branch="release-staging/2026-12-09", release_sha=SHA,
            pr_numbers=[201], changed_files=changed, diff_summary=diff_stat, domain_scoped=True,
        )
        self.assertEqual(
            hashlib.sha256(p1.encode("utf-8")).hexdigest(),
            hashlib.sha256(p2.encode("utf-8")).hexdigest(),
        )
        # Non-impacted Module Owner B with 0 matched files must Fail-Closed
        with self.assertRaisesRegex(ValueError, "Domain scoping produced 0 files.*Fail-Closed"):
            ra.build_owner_review_prompt(
                REPO_ROOT, "B", self.config,
                release_branch="release-staging/2026-12-09", release_sha=SHA,
                pr_numbers=[201], changed_files=changed, diff_summary=diff_stat, domain_scoped=True,
            )

    def test_truncated_git_diff_stat_path_matches_domain_file(self) -> None:
        long_file = "crates/memory-store/src/very/deeply/nested/module/storage_engine.rs"
        diff_stat = "\n".join([
            " .../very/deeply/nested/module/storage_engine.rs | 14 +++++++-------",
            " crates/bmcp-server/src/lib.rs                   |  2 ++",
            " 2 files changed, 9 insertions(+), 7 deletions(-)",
        ])
        filtered = dg.filter_diff_summary_for_domain(
            diff_stat, [long_file], total_files=2, owner_id="D"
        )
        self.assertIn("storage_engine.rs", filtered)
        self.assertNotIn("bmcp-server", filtered)
        self.assertIn("Global batch total: 2 files changed, 9 insertions(+), 7 deletions(-)", filtered)

    def test_rename_git_diff_stat_paths_not_dropped_and_prompt_mentions_batch_block(self) -> None:
        domain_files = [
            "crates/memory-store/src/new_engine.rs",
            "crates/memory-store/src/sub/index.rs",
            "crates/memory-store/src/migrated.rs",
        ]
        diff_stat = "\n".join([
            " crates/memory-store/src/{old_engine.rs => new_engine.rs} | 18 ++++++++----------",
            " crates/memory-store/src/{ => sub}/index.rs               |  4 ++--",
            " legacy/old_migrated.rs => crates/memory-store/src/migrated.rs | 10 +++++-----",
            " crates/bmcp-server/src/{a.rs => b.rs}                    |  6 +++---",
            " 4 files changed, 19 insertions(+), 19 deletions(-)",
        ])
        filtered = dg.filter_diff_summary_for_domain(
            diff_stat, domain_files, total_files=4, owner_id="D"
        )
        self.assertIn("old_engine.rs => new_engine.rs", filtered)
        self.assertIn("{ => sub}/index.rs", filtered)
        self.assertIn("legacy/old_migrated.rs => crates/memory-store/src/migrated.rs", filtered)
        self.assertNotIn("bmcp-server", filtered)
        self.assertIn("Global batch total: 4 files changed, 19 insertions(+), 19 deletions(-)", filtered)

        prompt_d = ra.build_owner_review_prompt(
            REPO_ROOT,
            "D",
            self.config,
            release_branch="release-staging/2026-12-09",
            release_sha=SHA,
            pr_numbers=[301],
            changed_files=domain_files,
            diff_summary=diff_stat,
            domain_scoped=True,
        )
        self.assertIn("batch_block", prompt_d)


if __name__ == "__main__":
    unittest.main()

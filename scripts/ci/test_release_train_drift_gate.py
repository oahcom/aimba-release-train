#!/usr/bin/env python3
"""Unit tests for domain-scoped Owner prompts (Issue #35)."""
from __future__ import annotations

import hashlib
import io
import json
import shutil
import subprocess
import sys
import tempfile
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


    def test_truncated_stat_suffix_without_slash_matches_domain_files(self) -> None:
        domain_files = [
            "03-memory-brain/decision-gate-post-retrieval-polarity-and-sufficiency-contract.en.md",
            "04-memory-compiler/decision-gate-tier0-triage-and-modality-contract.md",
        ]
        diff_stat = "\n".join([
            " ...trieval-polarity-and-sufficiency-contract.en.md | 20 ++++++++++++++++++++",
            " ...n-gate-tier0-triage-and-modality-contract.md     | 12 ++++++++++++",
            " ...some-unrelated-contract-file.md                   |  3 ++-",
            " 3 files changed, 35 insertions(+), 1 deletion(-)",
        ])
        filtered = dg.filter_diff_summary_for_domain(
            diff_stat, domain_files, total_files=3, owner_id="E"
        )
        self.assertIn("...trieval-polarity-and-sufficiency-contract.en.md", filtered)
        self.assertIn("...n-gate-tier0-triage-and-modality-contract.md", filtered)
        self.assertNotIn("some-unrelated", filtered)
        self.assertIn("(2/3 files)", filtered)

    def test_slim_domain_prompt_inlines_real_scoped_diff_and_empty_domain_is_safe(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aimba-owner-scoped-diff-") as td:
            work = Path(td)

            def git(*args: str) -> str:
                return subprocess.run(
                    ["git", "-C", str(work), *args], check=True, text=True, capture_output=True
                ).stdout

            subprocess.run(["git", "init", "-q", "-b", "main", str(work)], check=True, capture_output=True)
            git("config", "user.email", "owner-gate@example.invalid")
            git("config", "user.name", "Owner Gate Test")
            shutil.copytree(
                REPO_ROOT / "14-ai-development" / "prompts",
                work / "14-ai-development" / "prompts",
            )
            domain_rel = "03-memory-brain/decision-gate-post-retrieval-polarity-and-sufficiency-contract.en.md"
            other_rel = "crates/agent-integration/src/lib.rs"
            domain = work / domain_rel
            other = work / other_rel
            domain.parent.mkdir(parents=True, exist_ok=True)
            other.parent.mkdir(parents=True, exist_ok=True)
            domain.write_text("# contract\n", encoding="utf-8")
            other.write_text("pub const VALUE: u32 = 1;\n", encoding="utf-8")
            git("add", ".")
            git("commit", "-qm", "base")
            base = git("rev-parse", "HEAD").strip()
            domain.write_text("# contract\n\nscoped_evidence_marker = 42\n", encoding="utf-8")
            other.write_text("pub const VALUE: u32 = 2;\n", encoding="utf-8")
            git("add", ".")
            git("commit", "-qm", "head")
            head = git("rev-parse", "HEAD").strip()
            diff_stat = git("diff", "--stat", f"{base}..{head}")

            prompt = ra.build_owner_review_prompt(
                work, "D", self.config,
                release_branch="release-staging/2026-12-09", release_sha=head,
                pr_numbers=[77], changed_files=[domain_rel, other_rel],
                diff_summary=diff_stat, domain_scoped=True, base_sha=base, slim_prompt=True,
            )
            self.assertIn("diff --git a/03-memory-brain/", prompt)
            self.assertIn("scoped_evidence_marker = 42", prompt)
            self.assertIn("#### 域内真实 Diff", prompt)
            self.assertNotIn("diff --git a/crates/agent-integration/", prompt)
            self.assertNotIn("pub const VALUE: u32 = 2", prompt)

            empty_summary = " crates/agent-integration/src/lib.rs | 1 +\n 1 file changed, 1 insertion(+)"
            empty_filtered = dg.filter_diff_summary_for_domain(
                empty_summary, [], total_files=1, owner_id="D"
            )
            self.assertIn("(0/1 files)", empty_filtered)
            self.assertEqual(
                dg.append_scoped_diff_evidence(
                    "", repo_root=work, base_sha=base, head_sha=head, scoped_files=[], enabled=True
                ),
                "",
            )
            self.assertEqual(
                dg.append_scoped_diff_evidence(
                    "stat-only", repo_root=work / "missing-repo", base_sha=base, head_sha=head,
                    scoped_files=[domain_rel], enabled=True,
                ),
                "stat-only",
            )
            self.assertIn(
                "TRUNCATED",
                dg._cap_scoped_diff_text("x" * 500, 120, "scoped diff"),
            )


if __name__ == "__main__":
    unittest.main()

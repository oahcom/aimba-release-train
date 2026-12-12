"""Unit tests for Requirements 1-5: owner coverage, zero-orphan check, cross-repo domain responsibility,
Simplicity Owner K, slim prompts, and opt-in self-service PR preflight CLI."""
from __future__ import annotations

import hashlib
from pathlib import Path
import unittest

from scripts.ci import pr_preflight_cli as preflight
from scripts.ci import release_approval as ra
from scripts.ci import release_approval_roster as roster

REPO_ROOT = Path(__file__).resolve().parents[2]


class TestGovernanceAndPreflight(unittest.TestCase):
    def setUp(self) -> None:
        self.config = ra.load_release_owners()

    def test_req1_missing_coverage_filled_and_owner_j_added(self) -> None:
        paths = [
            ".governance/policy.yaml",
            "docs/governance/charter.md",
            "docs/en/01-system-architecture/overview.md",
            "docs/zh-CN/01-system-architecture/overview.md",
            "docs/en/13-engineering-decisions/adr-001.md",
            "docs/zh-CN/13-engineering-decisions/adr-001.md",
            ".github/workflows/ci.yml",
            "scripts/ci/release_train.py",
            "docs/en/12-testing-and-acceptance/plan.md",
            "Cargo.toml",
            "README.md",
        ]
        self.assertEqual(roster.find_orphan_paths(paths, self.config), [])
        roster.assert_no_orphan_paths(paths, self.config)
        impacted, chief = ra.resolve_impacted_owners(paths, self.config)
        self.assertEqual(chief, "A")
        self.assertIn("I", impacted)
        self.assertIn("J", impacted)
        self.assertIn("K", impacted)

    def test_req1_fail_closed_orphan_path_guard(self) -> None:
        orphans = roster.find_orphan_paths(
            ["unmapped-dir/mystery.py", "crates/memory-domain/src/lib.rs"],
            self.config,
        )
        self.assertEqual(orphans, ["unmapped-dir/mystery.py"])
        with self.assertRaisesRegex(ValueError, "Unowned orphan path"):
            roster.assert_no_orphan_paths(["unmapped-dir/mystery.py"], self.config)

    def test_req2_and_req3_cross_repo_domain_and_simplicity_owner_k(self) -> None:
        spec_k = self.config["owners"]["K"]
        self.assertTrue(spec_k.get("cross_cutting"))
        self.assertIs(spec_k.get("blocks_on_style_nits"), False)
        self.assertTrue((REPO_ROOT / spec_k["prompt_path"]).is_file())
        self.assertTrue((REPO_ROOT / self.config["owners"]["J"]["prompt_path"]).is_file())

        prompt = ra.build_owner_review_prompt(
            REPO_ROOT,
            "K",
            self.config,
            release_branch="release/2026-12-12",
            release_sha="a" * 40,
            pr_numbers=(4045,),
            changed_files=("scripts/ci/release_train.py",),
            diff_summary="",
            base_sha="b" * 40,
            slim_prompt=True,
        )
        self.assertIn("Cross-Repo Business-Domain Responsibility", prompt)
        self.assertIn("NEVER visibility boundaries", prompt)
        self.assertIn("Anti-Over-Engineering & Anti-Scaffolding Gate", prompt)
        self.assertIn("NEVER reject for style or formatting NITs", prompt)
        self.assertIn(f"`{'b' * 40}..{'a' * 40}`", prompt)

    def test_req4_and_req5_opt_in_preflight_cli_reuses_exact_builders_zero_drift(self) -> None:
        base_sha = "1" * 40
        head_sha = "2" * 40
        files = ["crates/bmcp-protocol/src/lib.rs", "scripts/ci/release_train.py"]
        plan = preflight.build_preflight_plan(
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_root=REPO_ROOT,
            pr_number=4046,
            base_sha=base_sha,
            head_sha=head_sha,
            changed_files=files,
            pr_title="test slim preflight",
            layer="both",
            config=self.config,
        )
        self.assertTrue(plan["opt_in"])
        self.assertTrue(plan["orphan_check_passed"])
        self.assertEqual(plan["impacted_owners"], ["H", "J", "K"])

        direct_l1 = ra.build_pr_review_prompt(
            repo="oahcom/AiMemoryBrainArchitecture",
            pr_number=4046,
            base_sha=base_sha,
            head_sha=head_sha,
            changed_files=files,
            pr_title="test slim preflight",
            impacted_owners=["H", "J", "K"],
        )
        self.assertEqual(
            plan["prompts"]["layer1"]["sha256"],
            hashlib.sha256(direct_l1.encode("utf-8")).hexdigest(),
        )
        direct_h = ra.build_owner_review_prompt(
            REPO_ROOT,
            "H",
            self.config,
            release_branch="release/preflight",
            release_sha=head_sha,
            pr_numbers=(4046,),
            changed_files=files,
            diff_summary="",
            impacted_owners=["H", "J", "K"],
            base_sha=base_sha,
            slim_prompt=True,
        )
        self.assertEqual(
            plan["prompts"]["owner_H"]["sha256"],
            hashlib.sha256(direct_h.encode("utf-8")).hexdigest(),
        )


if __name__ == "__main__":
    unittest.main()

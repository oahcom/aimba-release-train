"""Unit tests for Requirements 1-5: owner coverage, zero-orphan check, cross-repo domain responsibility,
Simplicity Owner K, slim prompts, and opt-in self-service PR preflight CLI."""
from __future__ import annotations

import hashlib
from pathlib import Path
import subprocess
import tempfile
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

    def test_req1_orphan_path_falls_back_to_chief_owner(self) -> None:
        orphans = roster.find_orphan_paths(
            ["unmapped-dir/mystery.py", "crates/memory-domain/src/lib.rs"],
            self.config,
        )
        self.assertEqual(orphans, ["unmapped-dir/mystery.py"])
        self.assertEqual(
            roster.assert_no_orphan_paths(["unmapped-dir/mystery.py"], self.config),
            ["unmapped-dir/mystery.py"],
        )
        impacted, chief = ra.resolve_impacted_owners(["unmapped-dir/mystery.txt"], self.config)
        self.assertEqual(impacted, [])
        self.assertEqual(chief, "A")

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
        files = ["crates/bmcp-protocol/src/lib.rs", "scripts/ci/release_train.py"]
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_repo = Path(tmpdir)
            subprocess.run(["git", "init", "-b", "main"], cwd=str(tmp_repo), check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(tmp_repo), check=True)
            subprocess.run(["git", "config", "user.name", "Test User"], cwd=str(tmp_repo), check=True)

            # Copy prompt contract files into the isolated temp git repo (no REPO_ROOT/.git dependency)
            prompt_rel_paths = [self.config["global_contract_path"]] + [
                spec["prompt_path"]
                for oid, spec in self.config["owners"].items()
                if oid in ("A", "H", "J", "K") and spec.get("prompt_path")
            ]
            for rel in prompt_rel_paths:
                dst = tmp_repo / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_text((REPO_ROOT / rel).read_text(encoding="utf-8"), encoding="utf-8")
            for rel in files:
                dst = tmp_repo / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_text("// baseline\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=str(tmp_repo), check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "chore: baseline"], cwd=str(tmp_repo), check=True, capture_output=True)
            base_sha = subprocess.run(
                ["git", "rev-parse", "HEAD"],
                cwd=str(tmp_repo),
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip().lower()

            for rel in files:
                (tmp_repo / rel).write_text("// updated\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=str(tmp_repo), check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "feat: update"], cwd=str(tmp_repo), check=True, capture_output=True)
            head_sha = subprocess.run(
                ["git", "rev-parse", "HEAD"],
                cwd=str(tmp_repo),
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip().lower()

            plan = preflight.build_preflight_plan(
                repo="oahcom/AiMemoryBrainArchitecture",
                repo_root=tmp_repo,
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
            self.assertEqual(plan["trusted_ref"], base_sha)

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
                tmp_repo,
                "H",
                self.config,
                release_branch="release/preflight",
                release_sha=head_sha,
                pr_numbers=(4046,),
                changed_files=files,
                diff_summary="",
                trusted_ref=base_sha,
                impacted_owners=["H", "J", "K"],
                domain_scoped=True,
                base_sha=base_sha,
                slim_prompt=True,
                repo="oahcom/AiMemoryBrainArchitecture",
            )
            self.assertEqual(
                plan["prompts"]["owner_H"]["sha256"],
                hashlib.sha256(direct_h.encode("utf-8")).hexdigest(),
            )
            self.assertTrue(plan["prompts"]["owner_H"]["domain_scoped"])
            self.assertEqual(plan["prompts"]["owner_H"]["trusted_ref"], base_sha)

    def test_07_prefix_boundary_and_v2_schema_validation_fail_closed(self) -> None:
        # Exact README paths in root_files must NOT match colliding filenames
        orphans = ra.find_orphan_paths(["docs/en/README.md.backup", "docs/README.md-unowned.py"], self.config)
        self.assertEqual(orphans, ["docs/README.md-unowned.py", "docs/en/README.md.backup"])
        # v2 schema validation must reject missing Owner J/K or bad schema_version
        bad_v2 = {"schema_version": 2, "chief_owner": "A", "owners": {"A": {"path_prefixes": ["docs/"]}}}
        with self.assertRaises(ValueError):
            ra._validate_release_owners_config(bad_v2, "test")
        bad_ver = {"schema_version": 99, "chief_owner": "A", "owners": {"A": {}}}
        with self.assertRaises(ValueError):
            ra._validate_release_owners_config(bad_ver, "test")
        # Production build_round_owner_prompt must plumb base_sha + slim_prompt=True
        from scripts.ci.release_train_owner_gate_collectors import OwnerGateRoundContext, build_round_owner_prompt
        captured: dict = {}
        class _DummyRA:
            @staticmethod
            def build_owner_review_prompt(*args, **kwargs):
                captured.update(kwargs)
                return "ok"
        ctx = OwnerGateRoundContext(
            tmpdir=REPO_ROOT, main_sha="1" * 40, staging_branch="release/staging", last_good_sha="2" * 40,
            round_num=1, owners_cfg=self.config, accepted=[1], integrated_pr_nums=[],
            changed_files=["README.md"], diff_summary="", impacted_module_owners=["K"],
            chief_owner="A", baseline_only=False, partial_batch=False, source_release_branch=None,
        )
        build_round_owner_prompt(ctx, "K", ra_mod=_DummyRA)
        self.assertEqual(captured.get("base_sha"), "1" * 40)
        self.assertTrue(captured.get("slim_prompt"))

    def test_baseline_noise_scope_tightened_fail_closed_and_within_budget(self) -> None:
        hard_floor = (
            'ANY security, contract, gate/CI, invariant, or P1 structural complexity defect '
            'introduced or touched by this batch (including any P0/P1 defect excused under a '
            '"legacy" or "pre-existing" label) MUST still trigger a strict Fail-Closed `REJECT`.'
        )
        for owner_id in ("A", "I", "J", "K"):
            prompt = ra.build_owner_review_prompt(
                REPO_ROOT,
                owner_id,
                self.config,
                release_branch="release/2026-12-12",
                release_sha="a" * 40,
                pr_numbers=(4056,),
                changed_files=("scripts/ci/release_approval.py",),
                diff_summary="",
                base_sha="b" * 40,
                slim_prompt=True,
            )
            self.assertIn("## Baseline Noise & Legacy Process Scope (Non-Blocking)", prompt)
            self.assertIn(
                "The baseline-noise exemptions below apply ONLY to pre-existing historical noise completely unrelated to this batch's diff",
                prompt,
            )
            self.assertIn("Separate Conditional Process Exemption (Stage 1):", prompt)
            self.assertIn("Fail-Closed Hard Floor", prompt)
            self.assertIn(hard_floor, prompt)
            self.assertLess(len(prompt.encode("utf-8")), 28000)

        # Non-slim + multi-file/large-diff budget compression must still preserve Hard Floor
        many_files = tuple(f"scripts/ci/module_{i:03d}.py" for i in range(250))
        large_diff = "\n".join(f"+ line {i} " + ("x" * 120) for i in range(120))
        compressed_prompt = ra.build_owner_review_prompt(
            REPO_ROOT,
            "A",
            self.config,
            release_branch="release/2026-12-12",
            release_sha="a" * 40,
            pr_numbers=(4056, 4057, 4058),
            changed_files=many_files,
            diff_summary=large_diff,
            base_sha="",
            slim_prompt=False,
        )
        self.assertIn("Fail-Closed Hard Floor", compressed_prompt)
        self.assertIn(hard_floor, compressed_prompt)
        self.assertIn("Separate Conditional Process Exemption (Stage 1):", compressed_prompt)
        self.assertLessEqual(len(compressed_prompt.encode("utf-8")), 28000)


if __name__ == "__main__":
    unittest.main()

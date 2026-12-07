#!/usr/bin/env python3
"""Unit tests for Stage 1 Impacted Owner Roster rendering and Fail-Closed guards."""

from __future__ import annotations

import hashlib
import unittest
from pathlib import Path

from scripts.ci import release_approval as ra

REPO_ROOT = Path(__file__).resolve().parents[2]
SHA = "a" * 40


class Stage1ImpactedOwnerRosterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.config = ra.load_release_owners()
        self.changed_dehi = [
            "crates/memory-storage-sqlite/src/forget_fence.rs",
            "crates/memory-compiler/src/lib.rs",
            "crates/bmcp-server/src/handler.rs",
        ]

    def test_backward_compatible_default_renders_resolved_impacted_and_non_impacted_owners(self) -> None:
        impacted, chief = ra.resolve_impacted_owners(self.changed_dehi, self.config)
        self.assertEqual(impacted, ["D", "E", "H", "I"])
        self.assertEqual(chief, "A")

        prompt = ra.build_owner_review_prompt(
            REPO_ROOT,
            "H",
            self.config,
            release_branch="release-staging/2026-12-07",
            release_sha=SHA,
            pr_numbers=[2949],
            changed_files=self.changed_dehi,
            diff_summary="3 files changed, 42 insertions(+)",
        )
        self.assertIn("## Stage 1 Impacted Owner Roster", prompt)
        self.assertIn("Impacted Stage 1 Owners (4): Owner D, Owner E, Owner H, Owner I", prompt)
        self.assertIn("Owner D (Memory Brain Architect): `PENDING`", prompt)
        self.assertIn("Owner E (Memory Compiler Architect): `PENDING`", prompt)
        self.assertIn("Owner H (BMCP Protocol Architect): `PENDING` (current reviewer)", prompt)
        self.assertIn("Owner I (Security & Governance Architect): `PENDING`", prompt)
        self.assertIn(
            "Owner C (Agent Integration Architect): `NOT_IMPACTED_BY_CHANGED_PATH_OWNERSHIP_MAP`",
            prompt,
        )
        self.assertIn(
            "Owner B (Domain Model Architect): `NOT_IMPACTED_BY_CHANGED_PATH_OWNERSHIP_MAP`",
            prompt,
        )
        self.assertIn("Stage 2 Final Gate: Owner A (Chief Release Owner)", prompt)
        # Existing L400 rule and anti-bias / reject rules remain intact.
        self.assertIn("missing a separate pre-train cross-owner sign-off memo", prompt)
        self.assertIn("NEVER skip or soften a `REJECT` for any real technical, protocol, architecture, or security defect", prompt)

    def test_dynamic_owner_statuses_and_prior_approvals_render_accurately(self) -> None:
        prior_d = ra.OwnerApproval(
            owner="D",
            release_sha=SHA,
            session_id="11111111-1111-4111-8111-111111111111",
            verdict="APPROVE",
            summary="Storage and forget fence invariants verified.",
        )
        prior_e = ra.OwnerApproval(
            owner="E",
            release_sha=SHA,
            session_id="11111111-1111-4111-8111-111111111112",
            verdict="APPROVE",
            summary="Compiler pass and ABI invariants verified.",
        )
        prompt = ra.build_owner_review_prompt(
            REPO_ROOT,
            "H",
            self.config,
            release_branch="release-staging/2026-12-07",
            release_sha=SHA,
            pr_numbers=[2949],
            changed_files=self.changed_dehi,
            diff_summary="3 files changed",
            prior_module_approvals=[prior_d, prior_e],
            impacted_owners=["D", "E", "H", "I"],
            owner_statuses={"D": "APPROVED", "E": "APPROVED", "H": "PENDING", "I": "PENDING"},
        )
        self.assertIn("Owner D (Memory Brain Architect): `APPROVED`", prompt)
        self.assertIn("Owner E (Memory Compiler Architect): `APPROVED`", prompt)
        self.assertIn("Owner H (BMCP Protocol Architect): `PENDING` (current reviewer)", prompt)
        self.assertIn("Owner I (Security & Governance Architect): `PENDING`", prompt)

    def test_stage2_chief_prompt_does_not_render_stage1_roster(self) -> None:
        prior_d = ra.OwnerApproval(
            owner="D",
            release_sha=SHA,
            session_id="11111111-1111-4111-8111-111111111111",
            verdict="APPROVE",
            summary="Storage and forget fence invariants verified.",
        )
        prompt = ra.build_owner_review_prompt(
            REPO_ROOT,
            "A",
            self.config,
            release_branch="release-staging/2026-12-07",
            release_sha=SHA,
            pr_numbers=[2949],
            changed_files=self.changed_dehi,
            diff_summary="3 files changed",
            prior_module_approvals=[prior_d],
        )
        self.assertNotIn("## Stage 1 Impacted Owner Roster", prompt)
        self.assertIn("## Stage 1 Module Owner Approvals (B-I)", prompt)

    def test_prompt_sha256_deterministic_across_repeated_calls(self) -> None:
        kwargs = dict(
            release_branch="release-staging/2026-12-07",
            release_sha=SHA,
            pr_numbers=[2949],
            changed_files=self.changed_dehi,
            diff_summary="3 files changed",
        )
        p1 = ra.build_owner_review_prompt(REPO_ROOT, "H", self.config, **kwargs)
        p2 = ra.build_owner_review_prompt(REPO_ROOT, "H", self.config, **kwargs)
        self.assertEqual(p1, p2)
        self.assertEqual(
            hashlib.sha256(p1.encode("utf-8")).hexdigest(),
            hashlib.sha256(p2.encode("utf-8")).hexdigest(),
        )

    def test_fail_closed_guards_on_roster_tampering_and_invalid_statuses(self) -> None:
        base_kwargs = dict(
            release_branch="release-staging/2026-12-07",
            release_sha=SHA,
            pr_numbers=[2949],
            changed_files=self.changed_dehi,
            diff_summary="3 files changed",
        )

        # 1. Explicit impacted_owners omitting path-resolved Owner I -> Fail-Closed
        with self.assertRaisesRegex(ValueError, "omits path-resolved owner"):
            ra.build_owner_review_prompt(
                REPO_ROOT, "H", self.config, impacted_owners=["D", "E", "H"], **base_kwargs
            )

        # 2. Invalid status string -> Fail-Closed
        with self.assertRaisesRegex(ValueError, "Invalid Stage 1 roster status"):
            ra.build_owner_review_prompt(
                REPO_ROOT, "H", self.config, owner_statuses={"I": "BYPASSED"}, **base_kwargs
            )

        # 3. Pre-marking current reviewer as APPROVED -> Fail-Closed
        with self.assertRaisesRegex(ValueError, "cannot be pre-marked APPROVED"):
            ra.build_owner_review_prompt(
                REPO_ROOT, "H", self.config, owner_statuses={"H": "APPROVED"}, **base_kwargs
            )

        # 4. Non-impacted Owner C given a Stage 1 status -> Fail-Closed
        with self.assertRaisesRegex(ValueError, "non-impacted or unknown Owner"):
            ra.build_owner_review_prompt(
                REPO_ROOT, "H", self.config, owner_statuses={"C": "APPROVED"}, **base_kwargs
            )

        # 5. Conflicting owner_statuses vs prior_module_approvals -> Fail-Closed
        prior_rej = ra.OwnerApproval(
            owner="D",
            release_sha=SHA,
            session_id="22222222-2222-4222-8222-222222222222",
            verdict="REJECT",
            rejected_prs=(2949,),
            summary="Concrete storage regression found.",
        )
        with self.assertRaisesRegex(ValueError, "conflicts with prior_module_approvals"):
            ra.build_owner_review_prompt(
                REPO_ROOT,
                "H",
                self.config,
                prior_module_approvals=[prior_rej],
                owner_statuses={"D": "APPROVED"},
                **base_kwargs,
            )

        # 6. Unbacked APPROVED or REJECTED without matching prior_module_approvals -> Fail-Closed
        with self.assertRaisesRegex(ValueError, "without a matching prior_module_approvals"):
            ra.build_owner_review_prompt(
                REPO_ROOT,
                "H",
                self.config,
                owner_statuses={"I": "APPROVED"},
                **base_kwargs,
            )
        with self.assertRaisesRegex(ValueError, "without a matching prior_module_approvals"):
            ra.build_owner_review_prompt(
                REPO_ROOT,
                "H",
                self.config,
                owner_statuses={"I": "REJECTED"},
                **base_kwargs,
            )

        # 7. Valid status (PENDING) cannot overwrite verified prior_module_approvals -> Fail-Closed
        prior_ok = ra.OwnerApproval(
            owner="D",
            release_sha=SHA,
            session_id="22222222-2222-4222-8222-222222222223",
            verdict="APPROVE",
            summary="Storage and forget fence invariants verified.",
        )
        with self.assertRaisesRegex(ValueError, "conflicts with prior_module_approvals"):
            ra.build_owner_review_prompt(
                REPO_ROOT,
                "H",
                self.config,
                prior_module_approvals=[prior_ok],
                owner_statuses={"D": "PENDING"},
                **base_kwargs,
            )

        # 8. Non-string status value -> Fail-Closed
        with self.assertRaisesRegex(ValueError, "must be a string"):
            ra.build_owner_review_prompt(
                REPO_ROOT,
                "H",
                self.config,
                owner_statuses={"I": None},  # type: ignore[dict-item]
                **base_kwargs,
            )

    def test_real_protocol_or_security_defect_still_blocks_promotion(self) -> None:
        reject_reply = (
            "Protocol schema mismatch on bmcp-server handler.\n\n"
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: H\n"
            f"release_sha: {SHA}\n"
            "session_id: 33333333-3333-4333-8333-333333333333\n"
            "verdict: REJECT\n"
            "rejected_prs: #2949\n"
            "summary: bmcp-server breaks wire compatibility on ForgetRequest envelope.\n"
        )
        parsed_h, reason = ra.parse_owner_approval(
            reject_reply,
            expected_owner="H",
            expected_sha=SHA,
            expected_session_id="33333333-3333-4333-8333-333333333333",
            require_expected_session_id=True,
        )
        self.assertEqual(reason, "OK")
        assert parsed_h is not None
        self.assertEqual(parsed_h.verdict, "REJECT")
        self.assertEqual(parsed_h.rejected_prs, (2949,))

        decision = ra.verify_all_owner_approvals(
            ["D", "E", "H", "I"],
            "A",
            [
                ra.OwnerApproval("D", SHA, "44444444-4444-4444-8444-444444444444", "APPROVE", summary="Storage verified."),
                ra.OwnerApproval("E", SHA, "55555555-5555-4555-8555-555555555555", "APPROVE", summary="Compiler verified."),
                parsed_h,
                ra.OwnerApproval("I", SHA, "66666666-6666-4666-8666-666666666666", "APPROVE", summary="Security verified."),
                ra.OwnerApproval("A", SHA, "77777777-7777-4777-8777-777777777777", "APPROVE", summary="Chief verified."),
            ],
            expected_sha=SHA,
        )
        self.assertFalse(decision.approved)
        self.assertEqual(decision.rejected_owners, ("H",))
        self.assertEqual(decision.rejected_prs, (2949,))


if __name__ == "__main__":
    unittest.main()

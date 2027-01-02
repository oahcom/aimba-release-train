"""Anti-cheat tests for Issue #570 pluggable strict document-approval policy."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
_CI_DIR = Path(__file__).resolve().parent
for _p in (str(_REPO_ROOT), str(_CI_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from scripts.ci.repo_profile import RepoProfileError, load_repo_profile  # noqa: E402
from scripts.ci.strict_doc_approval import (  # noqa: E402
    StrictDocApprovalConfigError,
    is_strict_doc_approval_pr,
    parse_strict_doc_approval_policy,
    resolve_strict_doc_approval_guards,
    verify_approval_frontmatter_whitelist,
)

_NORMATIVE_CANONICAL_UNDER_REVIEW = (
    b"---\n"
    b"document_metadata:\n"
    b"  steward: \"Architecture Governance\"\n"
    b"  lifecycle:\n"
    b"    approval:\n"
    b"      decision_status: Under-Review\n"
    b"      approval_applicability: Not-Applicable-To-Current-Version\n"
    b"  authority:\n"
    b"    canonical_status: Canonical\n"
    b"    normative_status: Normative\n"
    b"---\n"
    b"# Normative Doc\n\nBody text.\n"
)

_NORMATIVE_CANONICAL_APPROVED = (
    b"---\n"
    b"document_metadata:\n"
    b"  steward: \"Architecture Governance\"\n"
    b"  lifecycle:\n"
    b"    approval:\n"
    b"      decision_status: Approved\n"
    b"      approver: \"owner-i-signer-v1\"\n"
    b"      decision_date: \"2027-01-02\"\n"
    b"      approved_version:\n"
    b"        scheme: content-hash\n"
    b"        value: \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n"
    b"      approval_scope:\n"
    b"        type: Full-document\n"
    b"      approval_applicability: Applicable-To-Current-Version\n"
    b"      evidence_reference:\n"
    b"        - \"09-security-governance/approval-records/APR-2027-0001.yaml\"\n"
    b"      revocation: null\n"
    b"  authority:\n"
    b"    canonical_status: Canonical\n"
    b"    normative_status: Normative\n"
    b"---\n"
    b"# Normative Doc\n\nBody text.\n"
)

_INFORMATIVE_DOC = _NORMATIVE_CANONICAL_UNDER_REVIEW.replace(
    b"normative_status: Normative", b"normative_status: Informative"
)


class TestStrictDocApprovalPolicy(unittest.TestCase):
    def test_amba_repo_profile_loads_closed_nine_field_doc_approval(self) -> None:
        prof = load_repo_profile(
            _CI_DIR / "config" / "repo-profiles" / "oahcom__AiMemoryBrainArchitecture.json"
        )
        self.assertIsNotNone(prof.doc_approval)
        assert prof.doc_approval is not None
        self.assertTrue(prof.doc_approval.enabled)
        self.assertEqual(len(prof.doc_approval.allowed_approval_frontmatter_paths), 9)
        self.assertTrue(prof.doc_approval.disable_auto_bypass)
        self.assertTrue(prof.doc_approval.disable_dev_review_evidence)
        self.assertTrue(prof.doc_approval.disable_receipt_reuse)

    def test_scoping_matches_normative_canonical_and_skips_informative_and_mirrors(self) -> None:
        prof = load_repo_profile(
            _CI_DIR / "config" / "repo-profiles" / "oahcom__AiMemoryBrainArchitecture.json"
        )
        policy = prof.doc_approval
        files = {
            "00-governance/spec.md": _NORMATIVE_CANONICAL_UNDER_REVIEW,
            "00-governance/info.md": _INFORMATIVE_DOC,
            "docs/en/00-governance/spec.md": _NORMATIVE_CANONICAL_UNDER_REVIEW,
            "docs/zh-CN/00-governance/spec.md": _NORMATIVE_CANONICAL_UNDER_REVIEW,
        }
        self.assertTrue(is_strict_doc_approval_pr(policy, ["00-governance/spec.md"], files.get))
        self.assertFalse(is_strict_doc_approval_pr(policy, ["00-governance/info.md"], files.get))
        self.assertFalse(
            is_strict_doc_approval_pr(
                policy,
                ["docs/en/00-governance/spec.md", "docs/zh-CN/00-governance/spec.md"],
                files.get,
            )
        )

    def test_default_off_profile_keeps_all_normal_guards_untouched(self) -> None:
        guards = resolve_strict_doc_approval_guards(None, is_doc_approval_pr=True)
        self.assertFalse(guards.active)
        self.assertTrue(guards.allow_auto_bypass)
        self.assertTrue(guards.allow_dev_review_evidence)
        self.assertTrue(guards.allow_receipt_reuse)

    def test_active_strict_doc_approval_disables_all_three_shortcuts(self) -> None:
        prof = load_repo_profile(
            _CI_DIR / "config" / "repo-profiles" / "oahcom__AiMemoryBrainArchitecture.json"
        )
        guards = resolve_strict_doc_approval_guards(prof.doc_approval, is_doc_approval_pr=True)
        self.assertTrue(guards.active)
        self.assertFalse(guards.allow_auto_bypass)
        self.assertFalse(guards.allow_dev_review_evidence)
        self.assertFalse(guards.allow_receipt_reuse)

    def test_closed_frontmatter_whitelist_accepts_valid_and_rejects_tamper(self) -> None:
        prof = load_repo_profile(
            _CI_DIR / "config" / "repo-profiles" / "oahcom__AiMemoryBrainArchitecture.json"
        )
        assert prof.doc_approval is not None
        allowed = prof.doc_approval.allowed_approval_frontmatter_paths
        self.assertEqual(
            verify_approval_frontmatter_whitelist(
                _NORMATIVE_CANONICAL_UNDER_REVIEW, _NORMATIVE_CANONICAL_APPROVED, allowed
            ),
            [],
        )
        body_tamper = _NORMATIVE_CANONICAL_APPROVED.replace(b"Body text.", b"Body text!")
        self.assertTrue(
            any(
                "body bytes differ" in e
                for e in verify_approval_frontmatter_whitelist(
                    _NORMATIVE_CANONICAL_UNDER_REVIEW, body_tamper, allowed
                )
            )
        )
        fm_tamper = _NORMATIVE_CANONICAL_APPROVED.replace(
            b"normative_status: Normative", b"normative_status: Informative"
        )
        self.assertTrue(
            any(
                "non-whitelisted frontmatter path" in e and "normative_status" in e
                for e in verify_approval_frontmatter_whitelist(
                    _NORMATIVE_CANONICAL_UNDER_REVIEW, fm_tamper, allowed
                )
            )
        )

    def test_malformed_doc_approval_config_fails_closed(self) -> None:
        with self.assertRaises(StrictDocApprovalConfigError):
            parse_strict_doc_approval_policy({"enabled": True, "unknown_key": 1}, "test")

    def test_owner_a_prompt_includes_bounded_arbitration_contract(self) -> None:
        owner_a = (_REPO_ROOT / "14-ai-development/prompts/owners/A/owner-session-v2.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("Bounded Cross-Owner Conflict Arbitration (Issue #570)", owner_a)
        self.assertIn("有边界的跨 Owner 冲突仲裁权（Issue #570）", owner_a)


if __name__ == "__main__":
    unittest.main()

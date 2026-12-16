"""Behavior-contract tests for owner_scope_roster (roster loading, routing, domain scope fingerprints)."""
from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts.ci import owner_scope_roster as osr


def _sample_roster() -> dict:
    return {
        "schema_version": 1,
        "chief_owner": "A",
        "owners": {
            "A": {"id": "A", "name": "Chief", "role": "chief", "path_prefixes": []},
            "B": {"id": "B", "name": "Core", "role": "module", "path_prefixes": ["crates/core/"]},
            "C": {"id": "C", "name": "CI", "role": "module", "path_prefixes": ["scripts/ci/", ".github/"]},
        },
    }


def _git(cwd: Path, *args: str) -> str:
    return subprocess.check_output(["git", *args], cwd=str(cwd), text=True).strip()


class TestOwnerScopeRosterContract(unittest.TestCase):
    def test_load_release_owners_valid_and_fail_closed_invalid(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "release-owners.json"
            p.write_text(json.dumps(_sample_roster()), encoding="utf-8")
            cfg = osr.load_release_owners(p)
            self.assertEqual(cfg["chief_owner"], "A")
            self.assertEqual(sorted(cfg["owners"].keys()), ["A", "B", "C"])

            # Missing chief must fail closed
            bad = _sample_roster()
            bad["chief_owner"] = ""
            p.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaises(ValueError):
                osr.load_release_owners(p)

            # Missing owners dict must fail closed
            empty = {"schema_version": 1, "chief_owner": "A", "owners": {}}
            p.write_text(json.dumps(empty), encoding="utf-8")
            with self.assertRaises(ValueError):
                osr.load_release_owners(p)

    def test_load_release_owners_from_git_reads_exact_ref(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _git(repo, "init", "-b", "main")
            _git(repo, "config", "user.email", "t@example.com")
            _git(repo, "config", "user.name", "Test")
            cfg_path = repo / "config" / "release-owners.json"
            cfg_path.parent.mkdir(parents=True)
            cfg_path.write_text(json.dumps(_sample_roster()), encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "init")
            sha = _git(repo, "rev-parse", "HEAD")

            loaded = osr.load_release_owners_from_git(repo, sha, "config/release-owners.json")
            self.assertEqual(loaded["chief_owner"], "A")
            self.assertIn("B", loaded["owners"])

    def test_resolve_impacted_owners_and_orphan_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "release-owners.json"
            p.write_text(json.dumps(_sample_roster()), encoding="utf-8")
            cfg = osr.load_release_owners(p)

            impacted, chief = osr.resolve_impacted_owners(
                ["crates/core/src/lib.rs", "scripts/ci/owner_verdict.py"], cfg
            )
            self.assertEqual(chief, "A")
            self.assertEqual(impacted, ["B", "C"])

            strict_roster = {
                "schema_version": 1,
                "chief_owner": "A",
                "owners": {
                    "A": {"id": "A", "name": "Chief", "role": "chief", "path_prefixes": ["crates/core/"]},
                    "B": {"id": "B", "name": "Core", "role": "module", "path_prefixes": ["crates/core/"]},
                },
            }
            p.write_text(json.dumps(strict_roster), encoding="utf-8")
            strict_cfg = osr.load_release_owners(p)
            with self.assertRaises(ValueError):
                osr.assert_no_orphan_paths(["unowned/foo.txt"], strict_cfg, strict=True)

    def test_domain_scope_fingerprint_order_independent_and_isolated(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            _git(repo, "init", "-b", "main")
            _git(repo, "config", "user.email", "t@example.com")
            _git(repo, "config", "user.name", "Test")
            (repo / "crates" / "core").mkdir(parents=True)
            (repo / "scripts" / "ci").mkdir(parents=True)
            (repo / "crates" / "core" / "a.rs").write_text("fn a() {}\n", encoding="utf-8")
            (repo / "scripts" / "ci" / "x.py").write_text("x = 1\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "base")
            base = _git(repo, "rev-parse", "HEAD")

            (repo / "crates" / "core" / "a.rs").write_text("fn a() { let _ = 1; }\n", encoding="utf-8")
            (repo / "scripts" / "ci" / "x.py").write_text("x = 2\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "change both")
            head1 = _git(repo, "rev-parse", "HEAD")

            p = Path(td) / "roster.json"
            p.write_text(json.dumps(_sample_roster()), encoding="utf-8")
            cfg = osr.load_release_owners(p)

            fp_b1 = osr.compute_owner_domain_scope_fingerprint(
                repo, "B", cfg, base_sha=base, release_sha=head1,
                changed_files=["crates/core/a.rs", "scripts/ci/x.py"], repo="oahcom/AiMemoryBrainArchitecture",
            )
            fp_b1_rev = osr.compute_owner_domain_scope_fingerprint(
                repo, "B", cfg, base_sha=base, release_sha=head1,
                changed_files=["scripts/ci/x.py", "crates/core/a.rs"], repo="oahcom/AiMemoryBrainArchitecture",
            )
            self.assertIsNotNone(fp_b1)
            self.assertEqual(fp_b1, fp_b1_rev)

            # Mutating scripts/ci/x.py ONLY must NOT change owner B's domain fingerprint
            (repo / "scripts" / "ci" / "x.py").write_text("x = 3\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "change ci only")
            head2 = _git(repo, "rev-parse", "HEAD")

            fp_b2 = osr.compute_owner_domain_scope_fingerprint(
                repo, "B", cfg, base_sha=base, release_sha=head2,
                changed_files=["crates/core/a.rs", "scripts/ci/x.py"], repo="oahcom/AiMemoryBrainArchitecture",
            )
            fp_c1 = osr.compute_owner_domain_scope_fingerprint(
                repo, "C", cfg, base_sha=base, release_sha=head1,
                changed_files=["crates/core/a.rs", "scripts/ci/x.py"], repo="oahcom/AiMemoryBrainArchitecture",
            )
            fp_c2 = osr.compute_owner_domain_scope_fingerprint(
                repo, "C", cfg, base_sha=base, release_sha=head2,
                changed_files=["crates/core/a.rs", "scripts/ci/x.py"], repo="oahcom/AiMemoryBrainArchitecture",
            )
            self.assertEqual(fp_b1, fp_b2)
            self.assertNotEqual(fp_c1, fp_c2)


if __name__ == "__main__":
    unittest.main()

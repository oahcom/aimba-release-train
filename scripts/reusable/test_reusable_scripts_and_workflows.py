"""Static hygiene, security contract, and end-to-end tests for scripts/reusable/ & reusable-*.yml."""

from __future__ import annotations

import ast
import base64
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path
from unittest import mock

import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

REPO_ROOT = Path(__file__).resolve().parents[2]
REUSABLE_DIR = REPO_ROOT / "scripts" / "reusable"
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"
for _p in (str(REPO_ROOT), str(REUSABLE_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from scripts.ci._single_pr_owner_gate import verify_repo_baseline_digest_json
from scripts.ci.test_release_train_cc_split import _calc_cc, _calc_depth, _iter_scoped_functions
from scripts.reusable import (
    check_pr_base_release_guard as base_guard,
    check_release_boarding_preflight as preflight,
    check_release_pr_owner_gate as owner_gate,
    generate_baseline_digest as gen_digest,
    markdown_strip,
    release_diff_fingerprint as diff_fp,
)

EXPECTED_SCRIPTS = (
    "markdown_strip.py",
    "release_diff_fingerprint.py",
    "check_pr_base_release_guard.py",
    "check_release_boarding_preflight.py",
    "check_release_pr_owner_gate.py",
    "generate_baseline_digest.py",
)
EXPECTED_WORKFLOWS = (
    "reusable-pr-release-gate.yml",
    "reusable-owner-gate-oidc.yml",
    "reusable-baseline-digest.yml",
)
FORBIDDEN_IDENTITY_INPUTS = frozenset({
    "repo", "repository", "pr_number", "head_sha", "github_sha", "base_ref", "default_branch",
})
_USES_PIN_RE = re.compile(r"^[^@]+@[0-9a-f]{40}$")
_INLINE_EXPR_RE = re.compile(r"\$\{\{\s*(?:inputs|github\.event)\.")


class _FakeHttpResp(io.BytesIO):
    def __init__(self, body: bytes, status: int = 200) -> None:
        super().__init__(body)
        self.status = status

    def __enter__(self) -> "_FakeHttpResp":
        return self

    def __exit__(self, *_args: object) -> bool:
        return False


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True, capture_output=True, text=True,
        env={
            **os.environ,
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.com",
        },
    )
    return proc.stdout.strip()


class TestReusableStaticBudgetsAndWorkflowSecurity(unittest.TestCase):
    def test_reusable_scripts_line_cc_depth_and_lf_budgets(self) -> None:
        prod_files = sorted(
            p for p in REUSABLE_DIR.glob("*.py")
            if not p.name.startswith("test_")
        )
        self.assertEqual(sorted(p.name for p in prod_files), sorted(EXPECTED_SCRIPTS))
        cc_violations: list[tuple[str, int]] = []
        depth_violations: list[tuple[str, int]] = []
        for py in prod_files:
            raw = py.read_bytes()
            self.assertNotIn(b"\r", raw, f"{py.name} must use pure LF")
            src = raw.decode("utf-8")
            lines = src.splitlines()
            self.assertLess(len(lines), 1000, f"{py.name} has {len(lines)} lines (>= 1000)")
            tree = ast.parse(src, filename=str(py))
            for qualname, node in _iter_scoped_functions(tree):
                cc, depth = _calc_cc(node), _calc_depth(node)
                if cc > 25:
                    cc_violations.append((f"{py.name}:{qualname}", cc))
                if depth > 5:
                    depth_violations.append((f"{py.name}:{qualname}", depth))
        self.assertEqual(cc_violations, [], f"CC > 25 violations: {cc_violations}")
        self.assertEqual(depth_violations, [], f"depth > 5 violations: {depth_violations}")

    def test_reusable_workflows_pinned_sha_no_identity_inputs_and_safe_shell(self) -> None:
        for name in EXPECTED_WORKFLOWS:
            wf_path = WORKFLOWS_DIR / name
            self.assertTrue(wf_path.is_file(), f"Missing workflow {name}")
            raw = wf_path.read_bytes()
            self.assertNotIn(b"\r", raw, f"{name} must use pure LF")
            doc = yaml.safe_load(raw.decode("utf-8"))
            self.assertEqual(doc.get("permissions"), {}, f"{name} must declare empty top-level permissions")
            on_cfg = doc.get(True) if True in doc else doc.get("on")
            wc = on_cfg["workflow_call"]
            inputs = set((wc.get("inputs") or {}).keys())
            self.assertEqual(inputs & FORBIDDEN_IDENTITY_INPUTS, set(), f"{name} exposes forbidden identity inputs")
            jobs = doc["jobs"]
            self.assertTrue(jobs)
            for job_name, job in jobs.items():
                self.assertIn("permissions", job, f"{name}:{job_name} missing explicit permissions")
                for step in job.get("steps", []):
                    if "uses" in step:
                        self.assertRegex(step["uses"], _USES_PIN_RE, f"{name}:{job_name} unpinned uses: {step['uses']}")
                        with_cfg = step.get("with") or {}
                        if step["uses"].startswith("actions/checkout@"):
                            self.assertIs(with_cfg.get("persist-credentials"), False, f"{name}:{job_name} must disable persist-credentials")
                    if "run" in step:
                        self.assertIsNone(
                            _INLINE_EXPR_RE.search(step["run"]),
                            f"{name}:{job_name} directly interpolates inputs/event into run shell",
                        )


class TestReusableScriptsBehavior(unittest.TestCase):
    def test_markdown_strip_and_calendar_date(self) -> None:
        self.assertEqual(markdown_strip.parse_iso_calendar_date("2026-12-28"), date(2026, 12, 28))
        self.assertIsNone(markdown_strip.parse_iso_calendar_date("2026-02-30"))
        body = "keep\n```\nfake\n```\n> quoted\ncont\n\nafter"
        self.assertEqual(markdown_strip.strip_markdown_blocks(body), ["keep", "", "after"])

    def test_diff_fingerprint_and_ancestry_real_git(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _git(repo, "init", "-b", "main")
            (repo / "a.txt").write_text("v1\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "base")
            base_sha = _git(repo, "rev-parse", "HEAD")
            _git(repo, "checkout", "-b", "feat")
            (repo / "a.txt").write_text("v2\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "feat")
            feat_sha = _git(repo, "rev-parse", "HEAD")

            self.assertTrue(diff_fp.is_git_ancestor(repo, base_sha, feat_sha))
            self.assertFalse(diff_fp.is_git_ancestor(repo, feat_sha, base_sha))
            fp1 = diff_fp.compute_pr_diff_fingerprint(repo, base_sha, feat_sha)
            self.assertIsNotNone(fp1)
            self.assertIsNone(diff_fp.compute_pr_diff_fingerprint(repo, base_sha, base_sha))

            _git(repo, "checkout", "main")
            (repo / "other.txt").write_text("m\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "main-move")
            new_main = _git(repo, "rev-parse", "HEAD")
            _git(repo, "checkout", "feat")
            _git(repo, "merge", "--no-ff", "-m", "sync", "main")
            synced_sha = _git(repo, "rev-parse", "HEAD")
            fp2 = diff_fp.compute_pr_diff_fingerprint(repo, new_main, synced_sha)
            self.assertTrue(diff_fp.pr_diff_fingerprint_matches(fp1, fp2))

    def test_generate_baseline_digest_matches_control_plane_verifier(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _git(repo, "init", "-b", "trunk")
            (repo / "req.json").write_text(json.dumps({"required_contexts": ["ci / pytest"]}), encoding="utf-8")
            (repo / "red.txt").write_text("# comment\nNo bypass\nKeep LF\n", encoding="utf-8")
            (repo / "allow.yaml").write_text("entries:\n  - context: legacy\n    work_item_id: WI-1\n    expires_on: '2026-12-31'\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "init")
            head_sha = _git(repo, "rev-parse", "HEAD")
            out = repo / "baseline-digest.json"
            sha_out = repo / "baseline-digest.sha256"
            rc = gen_digest.main([
                "--repo", "oahcom/Sample-Repo",
                "--repo-root", str(repo),
                "--required-contexts-file", "req.json",
                "--red-lines-file", "red.txt",
                "--allowlist-file", "allow.yaml",
                "--default-branch", "trunk",
                "--release-mode", "single_pr_squash",
                "--output", str(out),
                "--sha256-out", str(sha_out),
            ])
            self.assertEqual(rc, 0)
            raw = out.read_bytes()
            self.assertNotIn(b"\r", raw)
            self.assertEqual(sha_out.read_text(encoding="ascii").strip(), hashlib.sha256(raw).hexdigest())
            code, reason = verify_repo_baseline_digest_json(
                out, expected_repo="oahcom/sample-repo", expected_main_sha=head_sha,
            )
            self.assertEqual((code, reason), (0, "ok"))

            bad_rc = gen_digest.main([
                "--repo", "oahcom/Sample-Repo",
                "--repo-root", str(repo),
                "--required-contexts-file", "../outside.json",
                "--red-lines-file", "red.txt",
            ])
            self.assertEqual(bad_rc, 1)

    def test_owner_gate_ed25519_and_oidc_payload_includes_github_sha(self) -> None:
        priv = Ed25519PrivateKey.generate()
        pub_pem = priv.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        head_sha = "a" * 40
        github_sha = "b" * 40
        event = {
            "number": 42, "base_ref": "trunk", "base_sha": "c" * 40,
            "head_ref": "feat/x", "head_sha": head_sha, "repo": "oahcom/sample-repo",
            "author": "dev", "is_same_repo": True, "draft": False,
        }
        receipt = owner_gate.OwnerReceipt(run=1, head=head_sha, status="passed", fp="1234567890abcdef")
        sig = priv.sign(owner_gate.canonical_receipt_payload(event, receipt)).hex()
        comment = {
            "user": {"login": "oahcom"},
            "body": f"<!-- aimba-owner-gate: run=1/2 head={head_sha} status=passed fp=1234567890abcdef sig={sig} -->",
        }
        parsed = owner_gate.extract_trusted_receipts(
            [comment], frozenset({"oahcom"}), event=event, signing_pubkey_pem=pub_pem, require_signature=True,
        )
        self.assertEqual(len(parsed), 1)
        self.assertIsNone(owner_gate.check_skip(event, frozenset({"oahcom"}), target_branch_pattern=owner_gate.resolve_target_branch_pattern("^trunk$")))
        self.assertEqual(owner_gate.evaluate_receipts(event, parsed)[0], 0)

        captured: list[tuple[str, dict | None]] = []

        def fake_opener(req, timeout=8):  # noqa: ARG001
            body = json.loads(req.data.decode("utf-8")) if req.data else None
            captured.append((req.full_url, body))
            if "oidc.example" in req.full_url:
                return _FakeHttpResp(json.dumps({"value": "jwt.tok.sig"}).encode("utf-8"))
            return _FakeHttpResp(b'{"ok":true}', status=202)

        with mock.patch.dict(os.environ, {
            owner_gate.TRIGGER_URL_ENV: "https://trigger.example/v1/trigger",
            owner_gate.TRIGGER_AUDIENCE_ENV: "https://trigger.example/aud",
            "ACTIONS_ID_TOKEN_REQUEST_URL": "https://oidc.example/token",
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "req-tok",
            "GITHUB_SHA": github_sha,
        }, clear=False):
            ok, detail = owner_gate.trigger_owner_gate_if_configured(event, opener=fake_opener)
        self.assertEqual((ok, detail), (True, "http_202"))
        self.assertEqual(captured[-1][1], {
            "repo": "oahcom/sample-repo", "pr_number": 42, "head_sha": head_sha, "github_sha": github_sha,
        })

        with mock.patch.dict(os.environ, {
            owner_gate.TRIGGER_URL_ENV: "https://trigger.example/v1/trigger",
            owner_gate.TRIGGER_AUDIENCE_ENV: "https://trigger.example/aud",
            "ACTIONS_ID_TOKEN_REQUEST_URL": "https://oidc.example/token",
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "req-tok",
            "GITHUB_SHA": "not-a-sha",
        }, clear=False):
            self.assertEqual(owner_gate.trigger_owner_gate_if_configured(event, opener=fake_opener), (False, "github_sha_invalid"))

        b64_pem = base64.b64encode(pub_pem).decode("ascii")
        self.assertEqual(owner_gate.normalize_public_key_pem(b64_pem), pub_pem)

    def test_base_guard_and_preflight_multi_repo_modes(self) -> None:
        ev = {
            "number": 7, "base_ref": "trunk", "head_ref": "feat/ok", "base_sha": "a" * 40,
            "head_sha": "b" * 40, "base_repo": "oahcom/demo", "repo": "oahcom/demo",
            "labels": ["ready-for-release"], "title": "feat", "body": "", "is_same_repo": True, "draft": False,
        }
        rc, _ = base_guard.evaluate(ev, None, today=date(2026, 12, 28), default_branch="trunk", release_mode="single_pr_squash")
        self.assertEqual(rc, 0)
        rc_rel, _ = base_guard.evaluate({**ev, "base_ref": "release/2026-12-28"}, "release/2026-12-28", default_branch="trunk", release_mode="single_pr_squash")
        self.assertEqual(rc_rel, 1)
        rc_sup, _ = base_guard.evaluate({**ev, "body": "Aimba-Supersedes-Commit: deadbeef"}, None, default_branch="trunk", release_mode="single_pr_squash")
        self.assertEqual(rc_sup, 1)

        ev_payload = json.dumps({
            "head_sha": "b" * 40, "verdict": "APPROVE_2X",
            "worker_session": "11111111-1111-4111-8111-111111111111",
            "reviewer_1": "22222222-2222-4222-8222-222222222222",
            "reviewer_2": "33333333-3333-4333-8333-333333333333",
        })
        comments = [{"author_association": "OWNER", "user": {"login": "oahcom"}, "body": f"<!-- AIMBA_REVIEW_EVIDENCE: {ev_payload} -->"}]
        p_rc, _ = preflight.evaluate_preflight(
            ev, comments_loader=lambda: comments,
            target_branch_pattern=preflight.resolve_target_branch_pattern("^trunk$"),
        )
        self.assertEqual(p_rc, 0)


if __name__ == "__main__":
    unittest.main()

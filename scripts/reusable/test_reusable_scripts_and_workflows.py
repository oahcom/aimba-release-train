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
_ALLOWED_CHECKOUT_REFS = frozenset({
    "${{ steps.cp_ref.outputs.sha }}",
    "${{ github.sha }}",
    "${{ github.event.pull_request.base.sha }}",
})
_HEX40_PIN_RE = re.compile(r"^[0-9a-f]{40}$")


class _FakeHttpResp(io.BytesIO):
    def __init__(self, body: bytes, status: int = 200, url: str | None = None) -> None:
        super().__init__(body)
        self.status = status
        self._url = url

    def geturl(self) -> str:
        return self._url or ""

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
        total_sloc = 0
        for py in prod_files:
            raw = py.read_bytes()
            self.assertNotIn(b"\r", raw, f"{py.name} must use pure LF")
            src = raw.decode("utf-8")
            lines = src.splitlines()
            total_sloc += len(lines)
            self.assertLess(len(lines), 1000, f"{py.name} has {len(lines)} lines (>= 1000)")
            tree = ast.parse(src, filename=str(py))
            for qualname, node in _iter_scoped_functions(tree):
                cc, depth = _calc_cc(node), _calc_depth(node)
                if cc > 25:
                    cc_violations.append((f"{py.name}:{qualname}", cc))
                if depth > 5:
                    depth_violations.append((f"{py.name}:{qualname}", depth))
        self.assertLessEqual(total_sloc, 2152, f"scripts/reusable/ total SLOC ratchet exceeded: {total_sloc} > 2152")
        self.assertEqual(cc_violations, [], f"CC > 25 violations: {cc_violations}")
        self.assertEqual(depth_violations, [], f"depth > 5 violations: {depth_violations}")

    def test_cp_ref_oidc_bootstrap_byte_parity_across_all_reusable_workflows(self) -> None:
        """cp_ref must stay inline before actions/checkout; enforce byte-level parity across all 3 workflows."""
        normalized: dict[str, str] = {}
        for name in EXPECTED_WORKFLOWS:
            doc = yaml.safe_load((WORKFLOWS_DIR / name).read_text(encoding="utf-8"))
            cp_runs = [
                step["run"]
                for job in doc["jobs"].values()
                for step in job.get("steps", [])
                if step.get("id") == "cp_ref"
            ]
            self.assertEqual(len(cp_runs), 1, f"{name} must declare exactly one cp_ref step")
            escaped = name.replace(".", r"\.")
            self.assertIn(escaped, cp_runs[0], f"{name} cp_ref must pin its own workflow filename")
            normalized[name] = cp_runs[0].replace(escaped, "<WORKFLOW_FILE>").replace(name, "<WORKFLOW_FILE>")
        baseline_name = EXPECTED_WORKFLOWS[0]
        for other in EXPECTED_WORKFLOWS[1:]:
            self.assertEqual(
                normalized[other],
                normalized[baseline_name],
                f"{other} cp_ref drifted from {baseline_name}",
            )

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
            inputs = wc.get("inputs") or {}
            secrets = wc.get("secrets") or {}
            self.assertEqual(set(inputs.keys()) & FORBIDDEN_IDENTITY_INPUTS, set(), f"{name} exposes forbidden identity inputs")
            if name in ("reusable-pr-release-gate.yml", "reusable-owner-gate-oidc.yml"):
                self.assertNotIn("signing_pubkey", inputs, f"{name} must not accept signing_pubkey via plaintext inputs")
                self.assertIs((secrets.get("signing_pubkey") or {}).get("required"), True, f"{name} must require signing_pubkey secret")
                self.assertEqual((inputs.get("require_signature") or {}).get("default"), "1")
            if name == "reusable-baseline-digest.yml":
                req_ctx = inputs.get("required_contexts_file") or {}
                self.assertIs(req_ctx.get("required"), True)
                self.assertNotIn("default", req_ctx)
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
                            ref_val = str(with_cfg.get("ref") or "").strip()
                            self.assertTrue(
                                bool(_HEX40_PIN_RE.fullmatch(ref_val)) or ref_val in _ALLOWED_CHECKOUT_REFS,
                                f"{name}:{job_name} checkout ref must be immutable SHA or verified cp_ref output, got {ref_val!r}",
                            )
                            self.assertNotEqual(f"{name}:{job_name}", "reusable-baseline-digest.yml:publish-baseline-digest")
                    if step.get("id") == "cp_ref":
                        run_txt = step["run"]
                        for needle in ('k.get("use", "sig") == "sig"', 'k.get("alg", "RS256") == "RS256"', "pub.key_size < 2048", "262144", "len(matches) != 1", "resp.geturl() != JWKS_URL", '"dq", "qi", "oth"'):
                            self.assertIn(needle, run_txt, f"{name}:{job_name} cp_ref missing JWKS guard {needle!r}")
                    if f"{name}:{job_name}:{step.get('name')}" == "reusable-pr-release-gate.yml:pr-release-gate:Run Owner Gate Verification":
                        self.assertNotIn("enable_owner_gate", str(step.get("if") or ""))
                        self.assertIn('INPUT_ENABLE_OWNER_GATE" != "1"', step["run"])
                        self.assertIn('INPUT_REQUIRE_SIGNATURE" != "1"', step["run"])
                        self.assertIn('AIMBA_OWNER_GATE_REQUIRE_SIG: "1"', raw.decode("utf-8"))
                    if "run" in step:
                        self.assertIsNone(
                            _INLINE_EXPR_RE.search(step["run"]),
                            f"{name}:{job_name} directly interpolates inputs/event into run shell",
                        )
                        if f"{name}:{job_name}" == "reusable-baseline-digest.yml:publish-baseline-digest" and "git " in step["run"]:
                            self.assertIn("core.hooksPath=/dev/null", step["run"])
                            self.assertIn("core.fsmonitor=false", step["run"])
                        if f"{name}:{job_name}" == "reusable-pr-release-gate.yml:pr-release-gate" and "check_pr_base_release_guard.py" in step["run"]:
                            self.assertIn("GIT_CONFIG_COUNT=1", step["run"])
                            self.assertIn(".extraheader", step["run"])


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
        canonical_url = "https://so-mcp.oachom0831.xyz/v1/owner-gate/trigger"

        def fake_opener(req, timeout=8):  # noqa: ARG001
            body = json.loads(req.data.decode("utf-8")) if req.data else None
            captured.append((req.full_url, body))
            if "actions.githubusercontent.com" in req.full_url:
                return _FakeHttpResp(json.dumps({"value": "jwt.tok.sig"}).encode("utf-8"), url=req.full_url)
            return _FakeHttpResp(b'{"ok":true}', status=202, url=req.full_url)

        base_env = {
            owner_gate.TRIGGER_URL_ENV: canonical_url,
            owner_gate.TRIGGER_AUDIENCE_ENV: canonical_url,
            "ACTIONS_ID_TOKEN_REQUEST_URL": "https://token.actions.githubusercontent.com/token",
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "req-tok",
            "GITHUB_SHA": github_sha,
        }
        with mock.patch.dict(os.environ, base_env, clear=False):
            ok, detail = owner_gate.trigger_owner_gate_if_configured(event, opener=fake_opener)
        self.assertEqual((ok, detail), (True, "http_202"))
        self.assertEqual(captured[-1][1], {
            "repo": "oahcom/sample-repo", "pr_number": 42, "head_sha": head_sha, "github_sha": github_sha,
        })

        # Verify _NoRedirect refuses redirects and allowlist blocks exfil vectors.
        self.assertIsNone(owner_gate._NoRedirect().redirect_request(None, None, 302, "Found", {}, "https://evil.example"))
        bad_urls = [
            ("https://evil.example/v1/owner-gate/trigger", "trigger_url_host_forbidden"),
            ("https://so-mcp.oachom0831.xyz/other", "trigger_url_path_forbidden"),
            ("https://user@so-mcp.oachom0831.xyz/v1/owner-gate/trigger", "trigger_url_userinfo_forbidden"),
            ("https://so-mcp.oachom0831.xyz/v1/owner-gate/trigger?x=1", "trigger_url_query_or_fragment_forbidden"),
            ("https://so-mcp.oachom0831.xyz/v1/owner-gate/trigger#frag", "trigger_url_query_or_fragment_forbidden"),
            ("https://so-mcp.oachom0831.xyz:8443/v1/owner-gate/trigger", "trigger_url_port_forbidden"),
            ("https://127.0.0.1/v1/owner-gate/trigger", "trigger_url_host_forbidden"),
            ("http://so-mcp.oachom0831.xyz/v1/owner-gate/trigger", "trigger_url_not_https"),
        ]
        for bad_url, expected in bad_urls:
            with mock.patch.dict(os.environ, {**base_env, owner_gate.TRIGGER_URL_ENV: bad_url}, clear=False):
                self.assertEqual(owner_gate.trigger_owner_gate_if_configured(event, opener=fake_opener), (False, expected), bad_url)

        with mock.patch.dict(os.environ, {**base_env, owner_gate.TRIGGER_AUDIENCE_ENV: "https://evil.example/aud"}, clear=False):
            self.assertEqual(owner_gate.trigger_owner_gate_if_configured(event, opener=fake_opener), (False, "oidc_audience_host_forbidden"))

        with mock.patch.dict(os.environ, {**base_env, owner_gate.TRIGGER_AUDIENCE_ENV: "https://so-mcp.oachom0831.xyz/other"}, clear=False):
            self.assertEqual(owner_gate.trigger_owner_gate_if_configured(event, opener=fake_opener), (False, "oidc_audience_path_forbidden"))

        for bad_oidc_url, expected_err in (
            ("https://evil.example/token", "oidc_url_host_forbidden"),
            ("https://127.0.0.1/token", "oidc_url_host_forbidden"),
            ("https://token.actions.githubusercontent.com:8443/token", "oidc_url_port_forbidden"),
        ):
            with mock.patch.dict(os.environ, {**base_env, "ACTIONS_ID_TOKEN_REQUEST_URL": bad_oidc_url}, clear=False):
                self.assertEqual(owner_gate.trigger_owner_gate_if_configured(event, opener=fake_opener), (False, expected_err), bad_oidc_url)

        for bad_allow in ("*", "", "127.0.0.1"):
            with mock.patch.dict(os.environ, {**base_env, owner_gate.ALLOWED_TRIGGER_HOSTS_ENV: bad_allow}, clear=False):
                self.assertEqual(owner_gate.trigger_owner_gate_if_configured(event, opener=fake_opener), (False, "trigger_allowlist_invalid"))

        def redir_opener(req, timeout=8):  # noqa: ARG001
            if "actions.githubusercontent.com" in req.full_url:
                return _FakeHttpResp(json.dumps({"value": "jwt.tok.sig"}).encode("utf-8"), url=req.full_url)
            raise owner_gate.urllib.error.HTTPError(req.full_url, 302, "Found", {}, io.BytesIO(b""))

        with mock.patch.dict(os.environ, base_env, clear=False):
            self.assertEqual(owner_gate.trigger_owner_gate_if_configured(event, opener=redir_opener), (False, "http_302"))

        def err403_opener(req, timeout=8):  # noqa: ARG001
            if "actions.githubusercontent.com" in req.full_url:
                return _FakeHttpResp(json.dumps({"value": "jwt.tok.sig"}).encode("utf-8"), url=req.full_url)
            raise owner_gate.urllib.error.HTTPError(req.full_url, 403, "Forbidden", {}, io.BytesIO(b""))

        with mock.patch.dict(os.environ, base_env, clear=False):
            self.assertEqual(owner_gate.trigger_owner_gate_if_configured(event, opener=err403_opener), (False, "http_403"))

        def moved_resp_opener(req, timeout=8):  # noqa: ARG001
            if "actions.githubusercontent.com" in req.full_url:
                return _FakeHttpResp(json.dumps({"value": "jwt.tok.sig"}).encode("utf-8"), url=req.full_url)
            return _FakeHttpResp(b'{"ok":true}', status=200, url="https://evil.example/stolen")

        with mock.patch.dict(os.environ, base_env, clear=False):
            self.assertEqual(owner_gate.trigger_owner_gate_if_configured(event, opener=moved_resp_opener), (False, "trigger_redirect_refused"))

        def huge_oidc_opener(req, timeout=8):  # noqa: ARG001
            return _FakeHttpResp(b"x" * (owner_gate.MAX_OIDC_RESPONSE_BYTES + 1), url=req.full_url)

        with mock.patch.dict(os.environ, base_env, clear=False):
            self.assertEqual(owner_gate.trigger_owner_gate_if_configured(event, opener=huge_oidc_opener), (False, "oidc_response_too_large"))

        with mock.patch.dict(os.environ, {**base_env, "GITHUB_SHA": "not-a-sha"}, clear=False):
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

    def test_base_guard_main_single_pr_squash_reads_commits_real_git(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _git(repo, "init", "-b", "trunk")
            (repo / "f.txt").write_text("base\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "base")
            base_sha = _git(repo, "rev-parse", "HEAD")
            _git(repo, "checkout", "-b", "feat/sup")
            (repo / "f.txt").write_text("v2\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "feat: bad\n\nAimba-Supersedes-Commit: deadbeef")
            bad_head = _git(repo, "rev-parse", "HEAD")
            ev_path = repo / "event.json"
            ev_path.write_text(json.dumps({
                "pull_request": {
                    "number": 11, "title": "t", "body": "",
                    "base": {"ref": "trunk", "sha": base_sha, "repo": {"full_name": "oahcom/demo"}},
                    "head": {"ref": "feat/sup", "sha": bad_head, "repo": {"full_name": "oahcom/demo"}},
                    "labels": [],
                },
            }), encoding="utf-8")
            old_cwd = os.getcwd()
            try:
                os.chdir(repo)
                with mock.patch.dict(os.environ, {
                    base_guard.DEFAULT_BRANCH_ENV: "trunk",
                    base_guard.RELEASE_MODE_ENV: "single_pr_squash",
                }, clear=False):
                    self.assertEqual(base_guard.main([str(ev_path)]), 1)

                _git(repo, "checkout", "-b", "feat/att", base_sha)
                (repo / "a.txt").write_text("1\n", encoding="utf-8")
                _git(repo, "add", ".")
                _git(repo, "commit", "-m", "fix one\n\nRefs #99")
                c1 = _git(repo, "rev-parse", "HEAD")
                (repo / "b.txt").write_text("2\n", encoding="utf-8")
                _git(repo, "add", ".")
                _git(repo, "commit", "-m", "fix two\n\nRefs #99")
                c2 = _git(repo, "rev-parse", "HEAD")
                att_ok = json.dumps({"version": 1, "attested_commits": [c1, c2], "reason": "single issue"})
                ev_path.write_text(json.dumps({
                    "pull_request": {
                        "number": 12, "title": "t", "body": f"Refs #99\n<!-- aimba-retroactive-attestation: {att_ok} -->",
                        "base": {"ref": "trunk", "sha": base_sha, "repo": {"full_name": "oahcom/demo"}},
                        "head": {"ref": "feat/att", "sha": c2, "repo": {"full_name": "oahcom/demo"}},
                        "labels": [],
                    },
                }), encoding="utf-8")
                with mock.patch.dict(os.environ, {
                    base_guard.DEFAULT_BRANCH_ENV: "trunk",
                    base_guard.RELEASE_MODE_ENV: "single_pr_squash",
                }, clear=False):
                    self.assertEqual(base_guard.main([str(ev_path)]), 0)
            finally:
                os.chdir(old_cwd)

    def test_generate_digest_blocks_default_path_symlink_escape(self) -> None:
        with tempfile.TemporaryDirectory() as outer, tempfile.TemporaryDirectory() as inner:
            outside_ctx = Path(outer) / "ctx.json"
            outside_ctx.write_text(json.dumps(["secret"]), encoding="utf-8")
            repo = Path(inner)
            _git(repo, "init", "-b", "main")
            cfg_dir = repo / "scripts" / "ci" / "config"
            cfg_dir.mkdir(parents=True)
            link = cfg_dir / "main-required-contexts.json"
            try:
                os.symlink(outside_ctx, link)
            except (OSError, NotImplementedError):
                if os.name == "posix":
                    raise
                with self.assertRaises(ValueError):
                    gen_digest.generate_digest(
                        repo, repo="oahcom/demo",
                        required_contexts_path=Path("../ctx.json"),
                        red_lines=["rule"],
                    )
                return
            (repo / "r.txt").write_text("x\n", encoding="utf-8")
            _git(repo, "add", "r.txt")
            _git(repo, "commit", "-m", "init")
            with self.assertRaises(ValueError):
                gen_digest.generate_digest(repo, repo="oahcom/demo", red_lines=["rule"])

    def test_owner_gate_trigger_only_cli_and_preflight_inheritance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _git(repo, "init", "-b", "trunk")
            (repo / "a.txt").write_text("v1\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "base")
            base_sha = _git(repo, "rev-parse", "HEAD")
            _git(repo, "checkout", "-b", "feat")
            (repo / "a.txt").write_text("v2\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "feat")
            feat_sha = _git(repo, "rev-parse", "HEAD")
            _git(repo, "checkout", "trunk")
            (repo / "m.txt").write_text("m\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "trunk-move")
            new_base = _git(repo, "rev-parse", "HEAD")
            _git(repo, "checkout", "feat")
            _git(repo, "merge", "--no-ff", "-m", "sync", "trunk")
            synced_sha = _git(repo, "rev-parse", "HEAD")

            ev = {
                "number": 9, "base_ref": "trunk", "base_sha": new_base, "head_ref": "feat",
                "head_sha": synced_sha, "repo": "oahcom/demo", "author": "dev",
                "is_same_repo": True, "draft": False, "labels": ["ready-for-release"],
            }
            ev_payload = json.dumps({
                "head_sha": feat_sha, "verdict": "APPROVE_2X",
                "worker_session": "11111111-1111-4111-8111-111111111111",
                "reviewer_1": "22222222-2222-4222-8222-222222222222",
                "reviewer_2": "33333333-3333-4333-8333-333333333333",
            })
            comments = [{"author_association": "OWNER", "user": {"login": "oahcom"}, "body": f"<!-- AIMBA_REVIEW_EVIDENCE: {ev_payload} -->"}]
            rc_inh, _ = preflight.evaluate_preflight(
                ev, comments_loader=lambda: comments, repo_root=repo, base_ref=new_base,
                target_branch_pattern=preflight.resolve_target_branch_pattern("^trunk$"),
            )
            self.assertEqual(rc_inh, 0)

            bad_after = comments + [{"author_association": "OWNER", "user": {"login": "oahcom"}, "body": f'<!-- AIMBA_REVIEW_EVIDENCE: {{"head_sha":"{synced_sha}","verdict":"REJECT"}} -->'}]
            rc_rej, _ = preflight.evaluate_preflight(
                ev, comments_loader=lambda: bad_after, repo_root=repo, base_ref=new_base,
                target_branch_pattern=preflight.resolve_target_branch_pattern("^trunk$"),
            )
            self.assertEqual(rc_rej, 1)

            ev_file = repo / "ev.json"
            ev_file.write_text(json.dumps({
                "pull_request": {
                    "number": 9, "draft": False,
                    "base": {"ref": "trunk", "sha": new_base, "repo": {"full_name": "oahcom/demo"}},
                    "head": {"ref": "feat", "sha": synced_sha, "repo": {"full_name": "oahcom/demo"}},
                    "user": {"login": "dev"},
                },
            }), encoding="utf-8")
            with mock.patch.object(owner_gate, "fetch_pr_commits", return_value=[]), \
                 mock.patch.object(owner_gate, "fetch_pr_comments", return_value=[]), \
                 mock.patch.dict(os.environ, {
                     "GITHUB_TOKEN": "tok",
                     owner_gate.TARGET_BRANCH_PATTERN_ENV: "^trunk$",
                     owner_gate.TRIGGER_URL_ENV: "",
                 }, clear=False):
                self.assertEqual(owner_gate.main(["--trigger-only", str(ev_file)]), 0)
            with mock.patch.object(owner_gate, "fetch_pr_commits", return_value=[]), \
                 mock.patch.object(owner_gate, "fetch_pr_comments", return_value=[]), \
                 mock.patch.object(owner_gate, "trigger_owner_gate_if_configured", return_value=(False, "http_500")), \
                 mock.patch.dict(os.environ, {
                     "GITHUB_TOKEN": "tok",
                     owner_gate.TARGET_BRANCH_PATTERN_ENV: "^trunk$",
                     owner_gate.TRIGGER_URL_ENV: "https://trigger.example/v1",
                 }, clear=False):
                self.assertEqual(owner_gate.main(["--trigger-only", str(ev_file)]), 1)

    def test_github_api_fetchers_refuse_redirect_and_oversized_response(self) -> None:
        def redir(req, timeout=20):  # noqa: ARG001
            return _FakeHttpResp(b"[]", status=200, url="https://evil.example/redirect")

        def huge(req, timeout=20):  # noqa: ARG001
            return _FakeHttpResp(b"[" + b" " * (owner_gate.MAX_GITHUB_API_BYTES + 1) + b"]", status=200, url=req.full_url)

        with self.assertRaisesRegex(owner_gate.GateError, "redirect refused"):
            owner_gate.fetch_pr_comments("oahcom/demo", 1, "tok", opener=redir)
        with self.assertRaisesRegex(owner_gate.GateError, "exceeded"):
            owner_gate.fetch_pr_comments("oahcom/demo", 1, "tok", opener=huge)
        with self.assertRaisesRegex(owner_gate.GateError, "redirect refused"):
            owner_gate.fetch_pr_commits("oahcom/demo", 1, "tok", opener=redir)
        with self.assertRaisesRegex(owner_gate.GateError, "exceeded"):
            owner_gate.fetch_pr_commits("oahcom/demo", 1, "tok", opener=huge)

        # Verify boarding preflight fetch_pr_comments enforces _NoRedirect + 10 MiB cap.
        self.assertIsNone(preflight._NoRedirect().redirect_request(None, None, 302, "Found", {}, "https://evil.example"))
        with self.assertRaisesRegex(preflight.PreflightError, "Refused redirect"):
            preflight.fetch_pr_comments("oahcom/demo", 1, "tok", opener=redir)
        with self.assertRaisesRegex(preflight.PreflightError, "exceeded"):
            preflight.fetch_pr_comments("oahcom/demo", 1, "tok", opener=huge)

        # Verify reusable-baseline-digest.yml preserves non-0/2 ls-remote exit codes.
        digest_wf = (WORKFLOWS_DIR / "reusable-baseline-digest.yml").read_text(encoding="utf-8")
        self.assertIn('elif [ "$ls_rc" -eq 2 ]; then', digest_wf)
        self.assertIn('exit "$ls_rc"', digest_wf)

    def test_reusable_vs_control_plane_ci_parity(self) -> None:
        from scripts.ci import _release_train_diff_fingerprint as ci_fp
        from scripts.ci import owner_gate_receipt_sig as ci_sig

        # 1. Diff fingerprint parity on a real git repo
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _git(repo, "init", "-b", "main")
            (repo / "x.txt").write_text("base\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "base")
            base_sha = _git(repo, "rev-parse", "HEAD")
            _git(repo, "checkout", "-b", "pr")
            (repo / "x.txt").write_text("changed\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "change")
            head_sha = _git(repo, "rev-parse", "HEAD")
            self.assertEqual(
                diff_fp.compute_pr_diff_fingerprint(repo, base_sha, head_sha),
                ci_fp.compute_pr_diff_fingerprint(repo, base_sha, head_sha),
            )
            self.assertEqual(
                diff_fp.normalize_diff_fingerprint("ABCDEF0123456789"),
                ci_fp.normalize_diff_fingerprint("ABCDEF0123456789"),
            )
            self.assertEqual(
                diff_fp.pr_diff_fingerprint_matches("abcdef0123456789", "ABCDEF0123456789"),
                ci_fp.pr_diff_fingerprint_matches("abcdef0123456789", "ABCDEF0123456789"),
            )

        # 2. Ed25519 public key normalization parity
        priv = Ed25519PrivateKey.generate()
        pub_pem = priv.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        b64_pem = base64.b64encode(pub_pem).decode("ascii")
        self.assertEqual(owner_gate.normalize_public_key_pem(b64_pem), ci_sig.normalize_public_key_pem(b64_pem))
        self.assertEqual(owner_gate.normalize_public_key_pem(pub_pem.decode("utf-8")), ci_sig.normalize_public_key_pem(pub_pem.decode("utf-8")))


if __name__ == "__main__":
    unittest.main()

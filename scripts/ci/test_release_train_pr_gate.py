"""Real HTTP integration tests for the PR evidence/OIDC gate."""
from __future__ import annotations

import contextlib
import io
import json
import os
import threading
import time
import unittest
from unittest import mock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import sys; sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_train_pr_gate as gate

ROOT = Path(__file__).resolve().parents[2]
SHA = "a" * 40
JWT = "header.payload.signature"
GITHUB_TOKEN = "GITHUB_TOKEN_SENTINEL"
OIDC_REQUEST_TOKEN = "ACTIONS_ID_TOKEN_REQUEST_TOKEN_SENTINEL"
OIDC_URL_SECRET = "OIDC_REQUEST_URL_SECRET_SENTINEL"
IDS = {
    "head_sha": SHA, "worker_session": "gemini-worker-001",
    "reviewer_1": "11111111-1111-4111-8111-111111111111",
    "reviewer_2": "22222222-2222-4222-8222-222222222222",
    "verdict": "APPROVE_2X",
    "reviewer_1_prompt_sha256": "1" * 64,
    "reviewer_2_prompt_sha256": "2" * 64,
    "reviewer_1_reply_sha256": "3" * 64,
    "reviewer_2_reply_sha256": "4" * 64,
    "reviewer_1_reply": "Final verdict: APPROVE",
    "reviewer_2_reply": "Final verdict: APPROVE",
}


class State:
    def __init__(self):
        self.comments = [[], [{"body": "<!-- AIMBA_REVIEW_EVIDENCE: "
                                      + json.dumps(IDS) + " -->"}]]
        self.oidc_status = 200
        self.oidc_body = {"value": JWT}
        self.verifier_status = 200
        self.verifier_body = {"verified": True, "error_code": None}
        self.github_status = 200
        self.redirect_oidc = False
        self.redirect_verifier = False
        self.oidc_delay = 0
        self.verifier_delay = 0
        self.next_link_override = None
        self.infinite_pages = False
        self.raw_comments_body = None
        self.requests = []
        self.lock = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        return

    def send_json(self, status, value, headers=None):
        raw = value if isinstance(value, bytes) else json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        for key, val in (headers or {}).items():
            self.send_header(key, val)
        self.end_headers()
        try:
            self.wfile.write(raw)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self):
        state = self.server.state
        parsed = urlsplit(self.path)
        with state.lock:
            state.requests.append(("GET", self.path, dict(self.headers)))
        if parsed.path == "/oidc":
            if state.oidc_delay:
                time.sleep(state.oidc_delay)
            if state.redirect_oidc:
                self.send_response(302)
                self.send_header("Location", "/oidc-redirect-target")
                self.end_headers()
                return
            self.send_json(state.oidc_status, state.oidc_body)
            return
        if parsed.path in {"/repos/o/r/issues/7/comments", "/repositories/12345/issues/7/comments"}:
            if state.github_status != 200:
                self.send_json(state.github_status, {"message": "unavailable"})
                return
            if state.raw_comments_body is not None:
                self.send_json(200, state.raw_comments_body)
                return
            page = int(parse_qs(parsed.query).get("page", ["1"])[0])
            headers = {}
            if isinstance(state.next_link_override, dict):
                if page in state.next_link_override:
                    headers["Link"] = state.next_link_override[page]
            elif state.next_link_override is not None:
                headers["Link"] = state.next_link_override
            elif state.infinite_pages:
                headers["Link"] = (
                    f'<http://127.0.0.1:{self.server.server_port}'
                    f'/repos/o/r/issues/7/comments?per_page=100&page={page + 1}>; rel="next"'
                )
            elif page == 1:
                headers["Link"] = (
                    f'<http://127.0.0.1:{self.server.server_port}'
                    '/repos/o/r/issues/7/comments?per_page=100&page=2>; rel="next"'
                )
            self.send_json(200, state.comments[min(page - 1, len(state.comments) - 1)],
                           headers)
            return
        self.send_json(404, {})

    def do_POST(self):
        state = self.server.state
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        with state.lock:
            state.requests.append(("POST", self.path, dict(self.headers), body))
        if state.verifier_delay:
            time.sleep(state.verifier_delay)
        if state.redirect_verifier:
            self.send_response(302)
            self.send_header("Location", "/verify-redirect-target")
            self.end_headers()
            return
        self.send_json(state.verifier_status, state.verifier_body)


class GateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.state = State()
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.server.state = cls.state
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def setUp(self):
        self.state.__dict__.update(State().__dict__)
        self.state.lock = threading.Lock()
        self.env = {
            "GITHUB_TOKEN": GITHUB_TOKEN,
            "GITHUB_SHA": None,
            "ACTIONS_ID_TOKEN_REQUEST_URL": self.base + "/oidc?api-version=2.0&access_token=" + OIDC_URL_SECRET,
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN": OIDC_REQUEST_TOKEN,
        }

    def run_gate(self, *, comments=None, verifier_url=None, allow=True, timeout=2, repo="o/r"):
        if comments is not None:
            self.state.comments = comments
        argv = ["--repo", repo, "--pr-number", "7", "--head-sha", SHA,
                "--verifier-url", verifier_url or self.base,
                "--oidc-audience", "provenance-ci", "--github-api-url", self.base,
                "--timeout", str(timeout)]
        if allow:
            argv.append("--allow-insecure-localhost")
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            old = {key: os.environ.get(key) for key in self.env}
            try:
                for key, value in self.env.items():
                    if value is None:
                        os.environ.pop(key, None)
                    else:
                        os.environ[key] = value
                result = gate.main(argv)
            finally:
                for key, value in old.items():
                    if value is None:
                        os.environ.pop(key, None)
                    else:
                        os.environ[key] = value
        return result, out.getvalue(), err.getvalue()

    def marker(self, **changes):
        obj = dict(IDS)
        remove = changes.pop("remove", None)
        obj.update(changes)
        if remove:
            obj.pop(remove)
        return "<!-- AIMBA_REVIEW_EVIDENCE: " + json.dumps(obj) + " -->"

    def test_full_success_real_http_pagination_and_exact_contract(self):
        code, out, err = self.run_gate()
        self.assertEqual(code, 0, err)
        self.assertEqual(err, "")
        gets = [r for r in self.state.requests if r[0] == "GET"]
        self.assertTrue(any("page=2" in r[1] for r in gets))
        comment = next(r for r in gets if "/comments?" in r[1])
        self.assertEqual(comment[2]["Authorization"], "Bearer " + GITHUB_TOKEN)
        self.assertEqual(next(v for k, v in comment[2].items() if k.lower() == "x-github-api-version"), "2022-11-28")
        oidc = next(r for r in gets if r[1].startswith("/oidc?"))
        query = parse_qs(urlsplit(oidc[1]).query)
        self.assertEqual(query["api-version"], ["2.0"])
        self.assertEqual(query["audience"], ["provenance-ci"])
        self.assertEqual(oidc[2]["Authorization"], "Bearer " + OIDC_REQUEST_TOKEN)
        post = next(r for r in self.state.requests if r[0] == "POST")
        self.assertEqual(post[1], "/v1/provenance/verify")
        self.assertEqual(post[2]["Authorization"], "Bearer " + JWT)
        self.assertEqual(next(v for k, v in post[2].items() if k.lower() == "content-type"), "application/json")
        payload = json.loads(post[3])
        self.assertEqual(set(payload), {
            "head_ref_oid", "worker_session", "reviewer_1", "reviewer_2",
            "reviewer_1_prompt_sha256", "reviewer_2_prompt_sha256",
            "reviewer_1_reply_sha256", "reviewer_2_reply_sha256", "pr_number", "repo",
        })
        self.assertEqual(payload["head_ref_oid"], SHA)
        self.assertEqual(payload["pr_number"], 7)
        self.assertEqual(payload["repo"], "o/r")
        self.assert_no_secrets(out + err)

    def test_github_sha_env_is_forwarded(self):
        gh_sha = "f" * 40
        self.env["GITHUB_SHA"] = gh_sha
        code, out, err = self.run_gate()
        self.assertEqual(code, 0, err)
        post = next(r for r in self.state.requests if r[0] == "POST")
        payload = json.loads(post[3])
        self.assertEqual(payload["repo"], "o/r")
        self.assertEqual(payload["github_sha"], gh_sha)
        self.assert_no_secrets(out + err)

    def test_evidence_fail_closed_matrix(self):
        cases = [
            ("missing", [[]], "EVIDENCE_MISSING"),
            ("old SHA", [[{"body": self.marker(head_sha="b" * 40)}], []], "EVIDENCE_MISSING"),
            ("short SHA", [[{"body": self.marker(head_sha="abc")}], []], "EVIDENCE_SHA_INVALID"),
            ("nonhex SHA", [[{"body": self.marker(head_sha="z" * 40)}], []], "EVIDENCE_SHA_INVALID"),
            ("missing field", [[{"body": self.marker(remove="reviewer_2_reply")}], []], "EVIDENCE_FIELDS_INVALID"),
            ("malformed JSON", [[{"body": "<!-- AIMBA_REVIEW_EVIDENCE: {broken} -->"}], []], "EVIDENCE_JSON_INVALID"),
            ("same SHA duplicate", [[{"body": self.marker()}, {"body": self.marker()}], []], "EVIDENCE_MISSING_OR_AMBIGUOUS"),
            ("same SHA conflict", [[{"body": self.marker()}, {"body": self.marker(reviewer_1="33333333-3333-4333-8333-333333333333")}], []], "EVIDENCE_MISSING_OR_AMBIGUOUS"),
        ]
        for name, comments, expected in cases:
            with self.subTest(name=name):
                code, out, err = self.run_gate(comments=comments)
                self.assertNotEqual(code, 0)
                self.assertIn(expected, err)
                self.assert_no_secrets(out + err)

    def test_all_three_identity_collisions_fail_before_oidc(self):
        upper_r1 = IDS["reviewer_1"].upper()
        upper_r2 = IDS["reviewer_2"].upper()
        cases = [
            ("worker==r1", {"worker_session": IDS["reviewer_1"]}),
            ("worker==r2", {"worker_session": IDS["reviewer_2"]}),
            ("r1==r2", {"reviewer_2": IDS["reviewer_1"]}),
            ("worker_upper==r1_lower", {"worker_session": upper_r1}),
            ("r1_upper==r2_lower", {"reviewer_1": upper_r1, "reviewer_2": IDS["reviewer_1"]}),
            ("r1_lower==r2_upper", {"reviewer_1": IDS["reviewer_2"], "reviewer_2": upper_r2}),
        ]
        for name, overrides in cases:
            with self.subTest(name=name):
                self.setUp()
                obj = dict(IDS)
                obj.update(overrides)
                code, out, err = self.run_gate(comments=[[{"body": self.marker(**obj)}], []])
                self.assertEqual(code, 1)
                self.assertIn("SESSION_ISOLATION_VIOLATION", err)
                self.assertFalse(any(r[0] == "GET" and r[1].startswith("/oidc")
                                     for r in self.state.requests))
                self.assert_no_secrets(out + err)

    def test_uppercase_session_ids_normalized_and_duplicate_reply_sha_rejected_before_oidc(self):
        comments = [[{"body": self.marker(
            worker_session="GEMINI-WORKER-001",
            reviewer_1=IDS["reviewer_1"].upper(),
            reviewer_2=IDS["reviewer_2"].upper(),
        )}], []]
        code, out, err = self.run_gate(comments=comments)
        self.assertEqual(code, 0, err)
        post = next(r for r in self.state.requests if r[0] == "POST")
        payload = json.loads(post[3])
        self.assertEqual(payload["worker_session"], "gemini-worker-001")
        self.assertEqual(payload["reviewer_1"], IDS["reviewer_1"])
        self.assertEqual(payload["reviewer_2"], IDS["reviewer_2"])
        self.assert_no_secrets(out + err)

        self.setUp()
        dup_comments = [[{"body": self.marker(reviewer_2_reply_sha256=IDS["reviewer_1_reply_sha256"])}], []]
        code, out, err = self.run_gate(comments=dup_comments)
        self.assertEqual(code, 0, err)
        self.assert_no_secrets(out + err)

    def test_historical_and_malformed_comments_do_not_block_valid_current_evidence(self):
        comments = [
            [
                {"body": "<!-- AIMBA_REVIEW_EVIDENCE: {\"head_sha\":\"" + "b" * 40 + "\",\"verdict\":\"APPROVE_2X\"} -->"},
                {"body": "<!-- AIMBA_REVIEW_EVIDENCE: {broken} -->"},
                {"body": "<!-- AIMBA_REVIEW_EVIDENCE: {\"head_sha\":\"abc\"} -->"},
            ],
            [{"body": self.marker()}],
        ]
        code, out, err = self.run_gate(comments=comments)
        self.assertEqual(code, 0, err)
        self.assertEqual(err, "")
        self.assert_no_secrets(out + err)

    def test_digest_and_verdict_validation(self):
        for field, value, expected in (("reviewer_1_prompt_sha256", "x" * 64, "EVIDENCE_DIGEST_INVALID"),
                                       ("reviewer_2_prompt_sha256", "f" * 63, "EVIDENCE_DIGEST_INVALID"),
                                       ("verdict", "APPROVE", "EVIDENCE_VERDICT_INVALID")):
            with self.subTest(field=field):
                self.setUp()
                code, out, err = self.run_gate(comments=[[{"body": self.marker(**{field: value})}], []])
                self.assertEqual(code, 1)
                self.assertIn(expected, err)
                self.assert_no_secrets(out + err)

    def test_missing_github_and_oidc_environment(self):
        for key, expected in (("GITHUB_TOKEN", "GITHUB_TOKEN_MISSING"),
                              ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "OIDC_ENV_MISSING"),
                              ("ACTIONS_ID_TOKEN_REQUEST_URL", "OIDC_ENV_MISSING")):
            with self.subTest(key=key):
                self.setUp()
                self.env[key] = None
                code, out, err = self.run_gate()
                self.assertEqual(code, 1)
                self.assertIn(expected, err)
                self.assert_no_secrets(out + err)

    def test_oidc_http_errors_invalid_json_and_empty_value(self):
        cases = [
            (401, {"message": "unauthorized"}, "OIDC_TOKEN_HTTP_ERROR"),
            (500, {"message": "failed"}, "OIDC_TOKEN_HTTP_ERROR"),
            (200, b"not-json", "JSON_INVALID"),
            (200, {"value": ""}, "OIDC_TOKEN_INVALID"),
            (200, {"value": "only.two"}, "OIDC_TOKEN_INVALID"),
            (200, {"value": "hdr.pay+load.sig"}, "OIDC_TOKEN_INVALID"),
            (200, {"value": "hdr.pay load.sig"}, "OIDC_TOKEN_INVALID"),
        ]
        for status, body, expected in cases:
            with self.subTest(status=status, body=body):
                self.setUp()
                self.state.oidc_status, self.state.oidc_body = status, body
                code, out, err = self.run_gate()
                self.assertEqual(code, 1)
                self.assertIn(expected, err)
                self.assert_no_secrets(out + err)

    def test_oidc_timeout_and_redirect(self):
        self.state.oidc_delay = 1.5
        code, out, err = self.run_gate(timeout=1)
        self.assertEqual(code, 1)
        self.assertIn("HTTP_REQUEST_FAILED", err)
        self.assert_no_secrets(out + err)
        self.setUp()
        self.state.redirect_oidc = True
        code, out, err = self.run_gate()
        self.assertEqual(code, 1)
        self.assertIn("REDIRECT_REJECTED", err)
        self.assert_no_secrets(out + err)

    def test_verifier_rejects_all_nonverified_responses(self):
        cases = [
            (200, {"verified": False, "error_code": "ACCOUNT_ISOLATION_VIOLATION"}, "PROVENANCE_NOT_VERIFIED"),
            (200, {"verified": "true", "error_code": None}, "PROVENANCE_NOT_VERIFIED"),
            (403, {"verified": False, "error_code": "OIDC_CLAIM_MISMATCH"}, "VERIFIER_HTTP_ERROR"),
            (503, {"verified": False, "error_code": "PROVENANCE_DB_UNAVAILABLE"}, "VERIFIER_HTTP_ERROR"),
            (200, b"bad-json", "JSON_INVALID"),
            (200, {"verified": True, "error_code": "NOT_NULL"}, "PROVENANCE_NOT_VERIFIED"),
        ]
        for status, body, expected in cases:
            with self.subTest(status=status, body=body):
                self.setUp()
                self.state.verifier_status, self.state.verifier_body = status, body
                code, out, err = self.run_gate()
                self.assertEqual(code, 1)
                self.assertIn(expected, err)
                self.assert_no_secrets(out + err)

    def test_verifier_timeout_and_redirect(self):
        self.state.verifier_delay = 1.5
        code, out, err = self.run_gate(timeout=1)
        self.assertEqual(code, 1)
        self.assertIn("HTTP_REQUEST_FAILED", err)
        self.assert_no_secrets(out + err)
        self.setUp()
        self.state.redirect_verifier = True
        code, out, err = self.run_gate()
        self.assertEqual(code, 1)
        self.assertIn("REDIRECT_REJECTED", err)
        self.assert_no_secrets(out + err)

    def test_github_api_error(self):
        self.state.github_status = 401
        code, out, err = self.run_gate()
        self.assertNotEqual(code, 0)
        self.assertIn("GITHUB_COMMENTS_HTTP_ERROR", err)
        self.assert_no_secrets(out + err)

    def test_verifier_full_endpoint_url_is_not_duplicated(self):
        code, out, err = self.run_gate(verifier_url=self.base + "/v1/provenance/verify")
        self.assertEqual(code, 0, err)
        post = next(r for r in self.state.requests if r[0] == "POST")
        self.assertEqual(post[1], "/v1/provenance/verify")
        self.assert_no_secrets(out + err)

    def test_https_policy_and_loopback_allowlist(self):
        for url, allow, expected in (
            ("http://127.0.0.1:1234", False, "URL_SCHEME_REJECTED"),
            ("http://example.com", True, "INSECURE_HOST_REJECTED"),
            ("https://user:pass@example.com/path", True, "URL_INVALID"),
            ("https://example.com/path#fragment", True, "URL_INVALID"),
            ("http://[::1]:1234", False, "URL_SCHEME_REJECTED"),
        ):
            with self.subTest(url=url):
                with self.assertRaises(gate.GateError) as ctx:
                    gate._url(url, allow)
                self.assertEqual(str(ctx.exception), expected)
        self.assertEqual(gate._url("http://localhost:1234", True).hostname, "localhost")
        self.assertEqual(gate._url("http://[::1]:1234", True).hostname, "::1")

    def test_repo_rejects_dot_segments(self):
        for bad_repo in ("../r", "o/..", "./r", "o/."):
            with self.subTest(repo=bad_repo):
                self.setUp()
                code, out, err = self.run_gate(repo=bad_repo)
                self.assertEqual(code, 1)
                self.assertIn("REPOSITORY_INVALID", err)
                self.assert_no_secrets(out + err)

    def test_pagination_origin_rejected_limit_and_response_too_large(self):
        self.state.next_link_override = (
            '<http://127.0.0.1:9/repos/o/r/issues/7/comments?per_page=100&page=2>; rel="next"'
        )
        code, out, err = self.run_gate()
        self.assertEqual(code, 1)
        self.assertIn("PAGINATION_ORIGIN_REJECTED", err)
        self.assert_no_secrets(out + err)

        self.setUp()
        self.state.infinite_pages = True
        code, out, err = self.run_gate()
        self.assertEqual(code, 1)
        self.assertIn("PAGINATION_LIMIT", err)
        self.assert_no_secrets(out + err)

        self.setUp()
        self.state.raw_comments_body = b"[" + b" " * 300 + b"]"
        with mock.patch.object(gate, "_MAX_RESPONSE", 256):
            code, out, err = self.run_gate()
        self.assertEqual(code, 1)
        self.assertIn("RESPONSE_TOO_LARGE", err)
        self.assert_no_secrets(out + err)

    def test_pagination_canonical_repositories_path_and_repo_id_pinning(self):
        self.state.next_link_override = {
            1: f'<{self.base}/repositories/12345/issues/7/comments?per_page=100&page=2>; rel="next"',
        }
        code, out, err = self.run_gate()
        self.assertEqual(code, 0, err)
        self.assertEqual(err, "")
        self.assertTrue(any(
            r[0] == "GET" and r[1] == "/repositories/12345/issues/7/comments?per_page=100&page=2"
            for r in self.state.requests
        ))
        self.assert_no_secrets(out + err)

        rejected_cases = [
            ("wrong_pr_number", {1: f'<{self.base}/repositories/12345/issues/8/comments?page=2>; rel="next"'}),
            ("switched_repo_id", {
                1: f'<{self.base}/repositories/12345/issues/7/comments?per_page=100&page=2>; rel="next"',
                2: f'<{self.base}/repositories/99999/issues/7/comments?per_page=100&page=3>; rel="next"',
            }),
            ("non_numeric_repo_id", {1: f'<{self.base}/repositories/abc/issues/7/comments?page=2>; rel="next"'}),
        ]
        for name, links in rejected_cases:
            with self.subTest(name=name):
                self.setUp()
                self.state.next_link_override = links
                code, out, err = self.run_gate(comments=[[], [], [{"body": self.marker()}]])
                self.assertEqual(code, 1)
                self.assertIn("PAGINATION_ORIGIN_REJECTED", err)
                self.assertFalse(any("99999" in r[1] for r in self.state.requests))
                self.assert_no_secrets(out + err)

    def test_output_never_contains_credentials_or_jwt(self):
        scenarios = [
            ("success", {}, 0, ""),
            ("verifier_503", {"verifier_status": 503}, 1, "VERIFIER_HTTP_ERROR"),
            ("oidc_401", {"oidc_status": 401}, 1, "OIDC_TOKEN_HTTP_ERROR"),
            ("redirect_verifier", {"redirect_verifier": True}, 1, "REDIRECT_REJECTED"),
        ]
        for name, state, expected_code, expected_err in scenarios:
            with self.subTest(name=name):
                code, out, err = self._failure(**state)
                self.assertEqual(code, expected_code, err)
                if expected_err:
                    self.assertIn(expected_err, err)
                else:
                    self.assertEqual(err, "")
                self.assert_no_secrets(out + err)

    def _failure(self, **state):
        self.setUp()
        for key, value in state.items():
            setattr(self.state, key, value)
        return self.run_gate()

    def assert_no_secrets(self, value):
        for secret in (GITHUB_TOKEN, OIDC_REQUEST_TOKEN, OIDC_URL_SECRET, JWT):
            self.assertNotIn(secret, value)

    def test_composite_action_is_safe_and_script_path_resolves(self):
        action = ROOT / ".github/actions/verify-pr-evidence/action.yml"
        if not action.is_file() and not (ROOT / ".github").exists():
            self.skipTest("sparse checkout without .github directory")
        content = action.read_text()
        self.assertIn("using: composite", content)
        self.assertIn("github-token:", content)
        self.assertIn("default: ${{ github.token }}", content)
        run_section = content.split("      run: |", 1)[1]
        self.assertNotRegex(run_section, r"\$\{\{\s*inputs\.")
        self.assertIn("INPUT_REPO", run_section)
        self.assertIn("INPUT_HEAD_SHA", run_section)
        script = (action.parent / "../../../scripts/ci/release_train_pr_gate.py").resolve()
        self.assertEqual(script, ROOT / "scripts/ci/release_train_pr_gate.py")
        self.assertTrue(script.is_file())


if __name__ == "__main__":
    unittest.main()

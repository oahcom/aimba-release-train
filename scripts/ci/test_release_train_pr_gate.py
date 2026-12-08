"""Real HTTP integration tests for the PR evidence/OIDC gate."""
from __future__ import annotations

import contextlib
import io
import json
import os
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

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
        if parsed.path == "/repos/o/r/issues/7/comments":
            if state.github_status != 200:
                self.send_json(state.github_status, {"message": "unavailable"})
                return
            page = int(parse_qs(parsed.query).get("page", ["1"])[0])
            headers = {}
            if page == 1:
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
            "ACTIONS_ID_TOKEN_REQUEST_URL": self.base + "/oidc?api-version=2.0&access_token=" + OIDC_URL_SECRET,
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN": OIDC_REQUEST_TOKEN,
        }

    def run_gate(self, *, comments=None, verifier_url=None, allow=True, timeout=2):
        if comments is not None:
            self.state.comments = comments
        argv = ["--repo", "o/r", "--pr-number", "7", "--head-sha", SHA,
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
            "reviewer_1_reply_sha256", "reviewer_2_reply_sha256", "pr_number",
        })
        self.assertEqual(payload["head_ref_oid"], SHA)
        self.assertEqual(payload["pr_number"], 7)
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
        for left, right in (("worker_session", "reviewer_1"),
                            ("worker_session", "reviewer_2"),
                            ("reviewer_1", "reviewer_2")):
            with self.subTest(left=left, right=right):
                obj = dict(IDS)
                if left == "worker_session":
                    obj["worker_session"] = IDS[right]
                else:
                    obj["reviewer_2"] = obj["reviewer_1"]
                code, out, err = self.run_gate(comments=[[{"body": self.marker(**obj)}], []])
                self.assertNotEqual(code, 0)
                self.assertIn("SESSION_ISOLATION_VIOLATION", err)
                self.assertFalse(any(r[0] == "GET" and r[1].startswith("/oidc")
                                     for r in self.state.requests))
                self.assert_no_secrets(out + err)

    def test_digest_and_verdict_validation(self):
        for field, value in (("reviewer_1_prompt_sha256", "x" * 64),
                             ("reviewer_2_reply_sha256", "f" * 63),
                             ("verdict", "APPROVE")):
            with self.subTest(field=field):
                code, out, err = self.run_gate(comments=[[{"body": self.marker(**{field: value})}], []])
                self.assertNotEqual(code, 0)
                self.assert_no_secrets(out + err)

    def test_missing_github_and_oidc_environment(self):
        for key in ("GITHUB_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_URL"):
            with self.subTest(key=key):
                self.env[key] = None
                code, out, err = self.run_gate()
                self.assertNotEqual(code, 0)
                self.assert_no_secrets(out + err)
                self.setUp()

    def test_oidc_http_errors_invalid_json_and_empty_value(self):
        for status, body in ((401, {"message": "unauthorized"}),
                             (500, {"message": "failed"}),
                             (200, b"not-json"), (200, {"value": ""}),
                             (200, {"value": "only.two"})):
            with self.subTest(status=status, body=body):
                self.state.oidc_status, self.state.oidc_body = status, body
                code, out, err = self.run_gate()
                self.assertNotEqual(code, 0)
                self.assert_no_secrets(out + err)

    def test_oidc_timeout_and_redirect(self):
        self.state.oidc_delay = 1.5
        code, out, err = self.run_gate(timeout=1)
        self.assertNotEqual(code, 0)
        self.assert_no_secrets(out + err)
        self.state.oidc_delay = 0
        self.state.redirect_oidc = True
        code, out, err = self.run_gate()
        self.assertNotEqual(code, 0)
        self.assertIn("REDIRECT_REJECTED", err)
        self.assert_no_secrets(out + err)

    def test_verifier_rejects_all_nonverified_responses(self):
        cases = [
            (200, {"verified": False, "error_code": "ACCOUNT_ISOLATION_VIOLATION"}),
            (200, {"verified": "true", "error_code": None}),
            (403, {"verified": False, "error_code": "OIDC_CLAIM_MISMATCH"}),
            (503, {"verified": False, "error_code": "PROVENANCE_DB_UNAVAILABLE"}),
            (200, b"bad-json"), (200, {"verified": True, "error_code": "NOT_NULL"}),
        ]
        for status, body in cases:
            with self.subTest(status=status, body=body):
                self.state.verifier_status, self.state.verifier_body = status, body
                code, out, err = self.run_gate()
                self.assertNotEqual(code, 0)
                self.assert_no_secrets(out + err)

    def test_verifier_timeout_and_redirect(self):
        self.state.verifier_delay = 1.5
        code, out, err = self.run_gate(timeout=1)
        self.assertNotEqual(code, 0)
        self.assert_no_secrets(out + err)
        self.state.verifier_delay = 0
        self.state.redirect_verifier = True
        code, out, err = self.run_gate()
        self.assertNotEqual(code, 0)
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
        with self.assertRaises(gate.GateError):
            gate._url("http://127.0.0.1:1234", False, require_https=False)
        with self.assertRaises(gate.GateError):
            gate._url("http://example.com", True, require_https=False)
        with self.assertRaises(gate.GateError):
            gate._url("https://user:pass@example.com/path", True)
        with self.assertRaises(gate.GateError):
            gate._url("https://example.com/path#fragment", True)
        with self.assertRaises(gate.GateError):
            gate._url("http://[::1]:1234", False, require_https=False)
        self.assertEqual(gate._url("http://localhost:1234", True,
                                   require_https=False).hostname, "localhost")
        self.assertEqual(gate._url("http://[::1]:1234", True,
                                   require_https=False).hostname, "::1")

    def test_output_never_contains_credentials_or_jwt(self):
        scenarios = [lambda: self.run_gate(),
                     lambda: self._failure(verifier_status=503),
                     lambda: self._failure(oidc_status=401),
                     lambda: self._failure(redirect_verifier=True)]
        for run in scenarios:
            _, out, err = run()
            self.assert_no_secrets(out + err)

    def _failure(self, **state):
        for key, value in state.items():
            setattr(self.state, key, value)
        return self.run_gate()

    def assert_no_secrets(self, value):
        for secret in (GITHUB_TOKEN, OIDC_REQUEST_TOKEN, OIDC_URL_SECRET, JWT):
            self.assertNotIn(secret, value)

    def test_composite_action_is_safe_and_script_path_resolves(self):
        action = ROOT / ".github/actions/verify-pr-evidence/action.yml"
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

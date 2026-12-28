"""CLI orchestration for `publish_review_evidence.py prompt-check|submit`."""
from __future__ import annotations

import argparse
import importlib
import json
import os
import re
import sqlite3
import sys
import urllib.error as _ue
import urllib.parse as _up
import urllib.request as _ur
from pathlib import Path
from typing import Any, Callable, Dict, Mapping, Optional, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

_MOD = sys.modules[__name__]
for _alias in ("release_train_evidence_cli", "scripts.ci.release_train_evidence_cli"):
    sys.modules.setdefault(_alias, _MOD)

_HEX_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
EXPECTED_SESSION_DB = "/var/lib/so-mcp/work-items.sqlite3"
DEFAULT_EVIDENCE_CLI_RECEIPT_CMD = "/usr/local/sbin/svc-gemini-receipts"
DEFAULT_EVIDENCE_CLI_SOMCP_PROVENANCE_URL = "http://127.0.0.1:8791/internal/provenance/worker-exists"
EVIDENCE_CLI_SUBPROCESS_TIMEOUT_S_ENV = "AIMBA_EVIDENCE_CLI_SUBPROCESS_TIMEOUT_S"
EVIDENCE_CLI_GH_MAX_RETRIES_ENV = "AIMBA_EVIDENCE_CLI_GH_MAX_RETRIES"
EVIDENCE_CLI_RECEIPT_CMD_ENV = "AIMBA_EVIDENCE_CLI_RECEIPT_CMD"
EVIDENCE_CLI_SOMCP_PROVENANCE_URL_ENV = "AIMBA_SOMCP_PROVENANCE_URL"
EVIDENCE_CLI_SOMCP_PROVENANCE_TIMEOUT_ENV = "AIMBA_SOMCP_PROVENANCE_TIMEOUT_S"
EVIDENCE_CLI_USE_SUDO_ENV = "AIMBA_EVIDENCE_CLI_USE_SUDO"
EVIDENCE_CLI_ENABLE_TARGET_PREFLIGHT_ENV = "AIMBA_EVIDENCE_CLI_ENABLE_TARGET_PREFLIGHT"
EVIDENCE_CLI_MAX_COMMENT_BYTES_ENV = "AIMBA_EVIDENCE_CLI_MAX_COMMENT_BYTES"
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_MAX_SOMCP_HTTP_RESPONSE_BYTES = 65536

_PR_BODY_BRACE_PATH_RE = re.compile(r"(?:[A-Za-z0-9_.-]+/)*\{[A-Za-z0-9_.-]+(?:,[A-Za-z0-9_.-]+)+\}(?:/[A-Za-z0-9_./-]+)?")
_ATTESTS_TRAILER_RE = re.compile(r"(?im)^Aimba-Attests-Commit:\s*([0-9a-fA-F,\s]+?)\s*$")
_ATTESTS_HTML_RE = re.compile(r"<!--\s*aimba-retroactive-attestation\b[^>]*?-->", re.IGNORECASE | re.DOTALL)


def _load_ci(name: str) -> Any:
    return sys.modules.get(f"scripts.ci.{name}") or sys.modules.get(name) or importlib.import_module(name)


class EvidenceCliError(RuntimeError):
    """Fail-Closed CLI error carrying structured error_kind (validation vs transient GitHub)."""

    def __init__(self, message: str, *, error_kind: str = "evidence_validation_error") -> None:
        super().__init__(message)
        self.error_kind = error_kind


def _validate_loopback_http_url(url: str) -> str:
    clean = (url or "").strip()
    p = _up.urlsplit(clean)
    if p.scheme != "http" or p.hostname not in _LOOPBACK_HOSTS or p.username is not None or p.password is not None or p.fragment or "#" in clean:
        raise EvidenceCliError(f"invalid {EVIDENCE_CLI_SOMCP_PROVENANCE_URL_ENV}={clean!r}: must be loopback http URL without userinfo or fragment")
    return clean


def load_evidence_cli_config(env: Mapping[str, str] | None = None) -> dict[str, Any]:
    """Parse bounded env vars for publish_review_evidence prompt-check / submit (fail-closed)."""
    rt_mod, common_mod = _load_ci("_release_train_turbo_runtime"), _load_ci("release_train_common")
    parse_int, parse_bool, em = rt_mod.parse_bounded_int_env, common_mod.parse_bool_env, (os.environ if env is None else env)
    bf, bs = frozenset({"0", "false"}), frozenset({"1", "true"})
    try:
        timeout_s = parse_int(EVIDENCE_CLI_SUBPROCESS_TIMEOUT_S_ENV, 60, min_value=5, max_value=300, env=em)
        gh_retries = parse_int(EVIDENCE_CLI_GH_MAX_RETRIES_ENV, 3, min_value=0, max_value=5, env=em)
        use_sudo = parse_bool(EVIDENCE_CLI_USE_SUDO_ENV, default=True, env=em, allowed_true=bs, allowed_false=bf, on_invalid="raise")
        enable_target = parse_bool(EVIDENCE_CLI_ENABLE_TARGET_PREFLIGHT_ENV, default=True, env=em, allowed_true=bs, allowed_false=bf, on_invalid="raise")
        max_bytes = parse_int(EVIDENCE_CLI_MAX_COMMENT_BYTES_ENV, 65536, min_value=4096, max_value=262144, env=em)
        parse_bool(common_mod.VERDICT_RELAX_HYPHEN_TECH_TERMS_ENV, default=True, env=em, allowed_true=frozenset({"1"}), allowed_false=frozenset({"0"}), on_invalid="raise")
        prov_timeout_s = rt_mod.parse_bounded_float_env(EVIDENCE_CLI_SOMCP_PROVENANCE_TIMEOUT_ENV, 5.0, min_value=0.5, max_value=30.0, strict_min=False, env=em)
    except ValueError as exc:
        raise EvidenceCliError(f"invalid evidence CLI env config: {exc}") from exc
    receipt_cmd = (em.get(EVIDENCE_CLI_RECEIPT_CMD_ENV) or DEFAULT_EVIDENCE_CLI_RECEIPT_CMD).strip()
    if not receipt_cmd or not Path(receipt_cmd).is_absolute():
        raise EvidenceCliError(f"invalid {EVIDENCE_CLI_RECEIPT_CMD_ENV}={receipt_cmd!r}: must be a non-empty absolute path")
    prov_url = _validate_loopback_http_url(em.get(EVIDENCE_CLI_SOMCP_PROVENANCE_URL_ENV) or DEFAULT_EVIDENCE_CLI_SOMCP_PROVENANCE_URL)
    return {
        "subprocess_timeout_s": timeout_s, "gh_max_retries": gh_retries, "receipt_cmd": receipt_cmd,
        "somcp_provenance_url": prov_url, "somcp_provenance_timeout_s": prov_timeout_s,
        "use_sudo": bool(use_sudo), "enable_target_preflight": bool(enable_target), "max_comment_bytes": max_bytes,
    }


def run_evidence_subprocess(
    argv: Sequence[str], *, cwd: str | None = None, input_text: str | None = None, timeout: float = 60.0,
) -> Any:
    """Execute subprocess in its own POSIX process group with SIGTERM/SIGINT reaping."""
    sg = _load_ci("release_train_signal_guard")
    return sg.run_cancellable_subprocess(list(argv), cwd=cwd, input_text=input_text, timeout=float(timeout))


def run_gh_with_retry(
    argv: Sequence[str], *, max_retries: int, timeout: float, input_text: str | None = None,
) -> str:
    """Run gh CLI with bounded transient retry and explicit transient vs validation error classification."""
    gh_retry = _load_ci("gh_transient_retry")

    def _op() -> str:
        proc = run_evidence_subprocess(argv, input_text=input_text, timeout=timeout)
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or f"rc={proc.returncode}").strip()
            raise RuntimeError(f"gh failed (rc={proc.returncode}): {detail}")
        return proc.stdout

    try:
        return gh_retry.run_with_transient_retry(_op, attempts=max(1, int(max_retries) + 1))
    except Exception as exc:
        is_tr = gh_retry.is_transient_error(exc) or gh_retry.is_rate_limit_error(exc)
        kind = "transient_github_error" if is_tr else "evidence_validation_error"
        raise EvidenceCliError(str(exc), error_kind=kind) from exc


def fetch_pr_snapshot_via_gh(repo: str, pr_number: int, *, cfg: Mapping[str, Any]) -> dict[str, Any]:
    raw = run_gh_with_retry(
        ["gh", "pr", "view", str(pr_number), "-R", repo, "--json", "title,body,headRefOid,labels"],
        max_retries=int(cfg["gh_max_retries"]), timeout=float(cfg["subprocess_timeout_s"]),
    )
    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise EvidenceCliError(f"malformed gh pr view JSON: {exc}", error_kind="transient_github_error") from exc
    if not isinstance(data, dict):
        raise EvidenceCliError("malformed gh pr view payload: expected JSON object", error_kind="transient_github_error")
    gh_mod = _load_ci("release_train_github")
    gh_cli = gh_mod.GitHubCLI(repo)
    gh_cli._run_with_transient_retry = lambda argv, **_kw: run_gh_with_retry(
        list(argv),
        max_retries=int(cfg["gh_max_retries"]),
        timeout=float(cfg["subprocess_timeout_s"]),
    )
    try:
        raw_comments = gh_cli.list_pr_comments(pr_number)
    except EvidenceCliError:
        raise
    except Exception as exc:
        raise EvidenceCliError(f"failed to list paginated PR comments: {exc}", error_kind="transient_github_error") from exc
    data["comments"] = [
        {**c, "url": str(c.get("html_url") or c.get("url") or "")}
        for c in raw_comments
        if isinstance(c, dict)
    ]
    return data


def post_pr_comment_via_gh(repo: str, pr_number: int, comment_body: str, *, cfg: Mapping[str, Any]) -> str:
    return run_gh_with_retry(
        ["gh", "pr", "comment", str(pr_number), "-R", repo, "--body-file", "-"],
        max_retries=int(cfg["gh_max_retries"]), timeout=float(cfg["subprocess_timeout_s"]), input_text=comment_body,
    ).strip()


def add_ready_for_release_label_via_gh(repo: str, pr_number: int, *, cfg: Mapping[str, Any]) -> None:
    run_gh_with_retry(
        ["gh", "pr", "edit", str(pr_number), "-R", repo, "--add-label", "ready-for-release"],
        max_retries=int(cfg["gh_max_retries"]), timeout=float(cfg["subprocess_timeout_s"]),
    )


def invoke_gemini_receipt_cmd(subcommand: str, request_obj: Mapping[str, Any], *, cfg: Mapping[str, Any]) -> dict[str, Any]:
    cmd = ["sudo", "-n", str(cfg["receipt_cmd"]), subcommand] if cfg.get("use_sudo") else [str(cfg["receipt_cmd"]), subcommand]
    proc = run_evidence_subprocess(
        cmd, input_text=json.dumps(dict(request_obj), ensure_ascii=False), timeout=float(cfg["subprocess_timeout_s"]),
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or f"rc={proc.returncode}").strip()
        raise EvidenceCliError(f"svc-gemini-receipts {subcommand} failed (rc={proc.returncode}): {detail}")
    raw = (proc.stdout or "").strip()
    if not raw:
        return {"ok": True}
    try:
        parsed = json.loads(raw)
    except ValueError as exc:
        raise EvidenceCliError(f"svc-gemini-receipts {subcommand} returned non-JSON: {raw[:200]}") from exc
    return parsed if isinstance(parsed, dict) else {"ok": True, "result": parsed}


def run_target_pr_body_claims_check(repo_dir: str, pr_body: str, *, timeout: float) -> tuple[bool, str]:
    script = Path(repo_dir) / "scripts" / "ci" / "check_pr_body_path_claims.py"
    if not script.is_file():
        return True, "skipped_script_absent"
    code = (
        "import importlib.util, json, sys; "
        "spec = importlib.util.spec_from_file_location('t_claims', sys.argv[1]); "
        "mod = importlib.util.module_from_spec(spec); sys.modules[spec.name] = mod\n"
        "try:\n"
        " spec.loader.exec_module(mod)\n"
        " _, viols = mod.extract_claims_and_syntax_violations(sys.stdin.read())\n"
        " print(json.dumps([getattr(v, 'code', str(v)) + ':' + getattr(v, 'raw_expr', '') for v in viols]))\n"
        "finally:\n"
        " sys.modules.pop(spec.name, None)\n"
    )
    proc = run_evidence_subprocess([sys.executable, "-c", code, str(script)], input_text=pr_body, timeout=timeout)
    if proc.returncode != 0:
        return False, f"target check_pr_body_path_claims.py error: {(proc.stderr or proc.stdout).strip()}"
    try:
        viols = json.loads(proc.stdout or "[]")
    except ValueError as exc:
        return False, f"target check_pr_body_path_claims.py invalid output: {exc}"
    if viols:
        return False, f"target PR body path claims violations: {'; '.join(str(v) for v in viols)}"
    return True, "ok"


def run_target_boarding_preflight_check(repo_dir: str, payload: Mapping[str, Any], *, timeout: float) -> tuple[bool, str]:
    script = Path(repo_dir) / "scripts" / "ci" / "check_release_boarding_preflight.py"
    if not script.is_file():
        return True, "skipped_script_absent"
    code = (
        "import importlib.util, json, pathlib, sys; sys.path.insert(0, str(pathlib.Path(sys.argv[1]).parent)); "
        "spec = importlib.util.spec_from_file_location('t_board', sys.argv[1]); "
        "mod = importlib.util.module_from_spec(spec); sys.modules[spec.name] = mod\n"
        "try:\n"
        " spec.loader.exec_module(mod)\n"
        " ev, err = mod.validate_evidence_payload(sys.stdin.read())\n"
        " print(json.dumps({'ok': ev is not None and err is None, 'error': err}))\n"
        "finally:\n"
        " sys.modules.pop(spec.name, None)\n"
    )
    proc = run_evidence_subprocess(
        [sys.executable, "-c", code, str(script)],
        input_text=json.dumps(dict(payload), ensure_ascii=False), timeout=timeout,
    )
    if proc.returncode != 0:
        return False, f"target check_release_boarding_preflight.py error: {(proc.stderr or proc.stdout).strip()}"
    try:
        res = json.loads(proc.stdout or "{}")
    except ValueError as exc:
        return False, f"target check_release_boarding_preflight.py invalid output: {exc}"
    return (True, "ok") if res.get("ok") else (False, f"target boarding preflight rejected payload: {res.get('error')}")


def resolve_cli_head_sha(
    head_sha: str | None, repo_dir: str, pr_snap: Mapping[str, Any] | None, timeout: float, *, field_name: str = "head_sha",
) -> str:
    cand = (head_sha or "").strip().lower() or str((pr_snap or {}).get("headRefOid") or "").strip().lower()
    if not cand and field_name == "head_sha":
        proc = run_evidence_subprocess(["git", "rev-parse", "--verify", "HEAD"], cwd=repo_dir, timeout=timeout)
        cand = proc.stdout.strip().lower() if proc.returncode == 0 else ""
    if not _HEX_SHA_RE.fullmatch(cand):
        raise EvidenceCliError(f"{field_name} must be a 40-char hex SHA, got {cand!r}")
    return cand


def _is_receipt_absent_error(exc: EvidenceCliError) -> bool:
    """Return True only when svc-gemini-receipts verify explicitly reports a missing receipt/table."""
    msg = str(exc).lower()
    return (
        "not found in trusted gemini receipts db" in msg
        or "gemini receipts table missing" in msg
        or "gemini receipts db absent at" in msg
        or "no such table: gemini_pr_review_receipts" in msg
    )


def handle_gemini_receipts(
    *, slots: Sequence[tuple[str, str, str, str, str]], repo: str, pr_number: int, head_sha: str,
    apply: bool, skip_record: bool, cfg: Mapping[str, Any], is_gemini_fn: Callable[[str], bool], sha256_fn: Callable[[str], str],
) -> str:
    if not any(is_gemini_fn(p) for _, _, p, _, _ in slots):
        return "not_applicable"
    if not apply and not skip_record:
        return "dry_run_skipped_record"
    for role, sid, prov, prompt, reply in slots:
        if not is_gemini_fn(prov):
            continue
        verify_req = {
            "review_id": sid, "repo": repo, "pr_number": pr_number, "head_sha": head_sha,
            "reviewer_slot": role, "expected_prompt_sha256": sha256_fn(prompt),
            "expected_reply_sha256": sha256_fn(reply), "inline_reply": reply,
        }
        if apply and not skip_record:
            # Fail-Closed idempotency: verify first; skip duplicate record-pr-review ONLY when an
            # exact, already-valid receipt verifies cleanly. Fall through to record-pr-review ONLY
            # when verify unambiguously reports that the receipt/table is absent; hash/HMAC tamper
            # or transient/sudo errors re-raise immediately without attempting a write.
            try:
                invoke_gemini_receipt_cmd("verify", verify_req, cfg=cfg)
                continue
            except EvidenceCliError as exc:
                if not _is_receipt_absent_error(exc):
                    raise
            invoke_gemini_receipt_cmd(
                "record-pr-review",
                {"review_id": sid, "repo": repo, "pr_number": pr_number, "head_sha": head_sha, "reviewer_slot": role, "prompt": prompt, "reply": reply},
                cfg=cfg,
            )
        invoke_gemini_receipt_cmd("verify", verify_req, cfg=cfg)
    return "verified"


def verify_pr_body_matches_remote(
    pr_body_text: str | None, pr_snap: Mapping[str, Any] | None, *, apply: bool, sha256_fn: Callable[[str], str],
) -> str:
    if pr_body_text is None:
        return str((pr_snap or {}).get("body") or "")
    if apply:
        local_sha = sha256_fn(pr_body_text)
        remote_sha = sha256_fn(str((pr_snap or {}).get("body") or ""))
        if local_sha != remote_sha:
            raise EvidenceCliError(
                f"--pr-body-file SHA256 ({local_sha[:12]}) does not match live GitHub PR body SHA256 ({remote_sha[:12]})"
            )
    return pr_body_text


def merge_and_validate_combine_commits(pr_comb: Sequence[str], cli_comb: Sequence[str] | None) -> tuple[str, ...]:
    comb_mod = _load_ci("_release_train_combine_commit")
    cleaned_cli: list[str] = []
    for raw in cli_comb or ():
        cand = str(raw).strip().lower()
        if not _HEX_SHA_RE.fullmatch(cand):
            raise EvidenceCliError(f"invalid --combine-with-commit SHA {raw!r} (40-char hex required)")
        cleaned_cli.append(cand)
    all_comb = tuple(dict.fromkeys([*pr_comb, *cleaned_cli]))
    max_comb = comb_mod.MAX_COMBINE_UNIT_COMMITS - 1
    if len(all_comb) > max_comb:
        raise EvidenceCliError(f"combine_with_commits count {len(all_comb)} exceeds limit {max_comb}")
    return all_comb


def build_validated_submit_slots(
    reviewer_1: str, p1: str, p1_text: str | None, r1_text: str | None,
    reviewer_2: str, p2: str, p2_text: str | None, r2_text: str | None,
) -> tuple[tuple[str, str, str, str, str], ...]:
    out: list[tuple[str, str, str, str, str]] = []
    for role, sid, prov, prm, rep in (("reviewer_1", reviewer_1, p1, p1_text, r1_text), ("reviewer_2", reviewer_2, p2, p2_text, r2_text)):
        flag_prefix = role.replace("_", "-")
        if prm is None:
            raise EvidenceCliError(f"submit requires --{flag_prefix}-prompt-file (provider={prov})")
        if rep is None:
            raise EvidenceCliError(f"submit requires --{flag_prefix}-reply-file (provider={prov})")
        out.append((role, sid, prov, prm, rep))
    return tuple(out)


def check_gemini_receipt_head_sha_protocol(
    slots: Sequence[tuple[str, str, str, str, str]], *, head_sha: str, integration_sha: str | None,
    apply: bool, skip_record: bool, is_gemini_fn: Callable[[str], bool],
) -> None:
    if not integration_sha or not (apply or skip_record):
        return
    for role, sid, prov, prm, _ in slots:
        if is_gemini_fn(prov) and head_sha not in prm.lower():
            raise EvidenceCliError(
                f"{role} {sid} prompt binds integration_commit_sha {integration_sha[:12]} without head_sha {head_sha[:12]}; "
                "svc-gemini-receipts requires head_sha in Gemini review prompts when --apply or --skip-record-receipt is used"
            )


class _NoRedirectHandler(_ur.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        raise EvidenceCliError(f"so-mcp provenance HTTP redirect rejected (status={code})")


def _check_worker_via_somcp_http(worker_session: str, *, cfg: Mapping[str, Any]) -> bool:
    ev_mod = _load_ci("release_train_evidence")
    sid = worker_session.strip().lower()
    if not ev_mod.UUID_SESSION_RE.fullmatch(sid):
        raise EvidenceCliError(f"worker_session {sid!r} is not a valid ChatGPT UUID")
    url = _validate_loopback_http_url(str(cfg.get("somcp_provenance_url") or DEFAULT_EVIDENCE_CLI_SOMCP_PROVENANCE_URL))
    raw_timeout = cfg.get("somcp_provenance_timeout_s")
    try:
        timeout_s = _load_ci("_release_train_turbo_runtime").parse_bounded_float_env(EVIDENCE_CLI_SOMCP_PROVENANCE_TIMEOUT_ENV, 5.0, min_value=0.5, max_value=30.0, strict_min=False, explicit=None if raw_timeout in (None, "") else raw_timeout, env={})
    except ValueError as exc:
        raise EvidenceCliError(f"invalid evidence CLI env config: {exc}") from exc
    req = _ur.Request(f"{url}{'&' if '?' in url else '?'}{_up.urlencode({'conversation_id': sid})}", method="GET")
    opener = _ur.build_opener(_ur.ProxyHandler({}), _NoRedirectHandler())
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            status, raw = int(getattr(resp, "status", resp.getcode())), resp.read(_MAX_SOMCP_HTTP_RESPONSE_BYTES + 1)
    except EvidenceCliError:
        raise
    except _ue.HTTPError as exc:
        raise EvidenceCliError(f"so-mcp provenance HTTP error (status={exc.code}) for {url}") from exc
    except (_ue.URLError, TimeoutError, OSError) as exc:
        raise EvidenceCliError(f"so-mcp provenance HTTP request failed for {url}: {exc}") from exc
    if status != 200:
        raise EvidenceCliError(f"so-mcp provenance HTTP returned unexpected status={status} for {url}")
    if len(raw) > _MAX_SOMCP_HTTP_RESPONSE_BYTES:
        raise EvidenceCliError(f"so-mcp provenance HTTP response exceeded {_MAX_SOMCP_HTTP_RESPONSE_BYTES} bytes for {url}")
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise EvidenceCliError(f"so-mcp provenance HTTP returned non-JSON: {raw[:200]!r}") from exc
    if not isinstance(parsed, dict) or parsed.get("ok") is not True or not isinstance(parsed.get("exists"), bool):
        raise EvidenceCliError(f"so-mcp provenance HTTP returned invalid payload: {parsed!r}")
    if "conversation_id" in parsed and (not isinstance(parsed["conversation_id"], str) or parsed["conversation_id"] != sid):
        raise EvidenceCliError(f"so-mcp provenance HTTP conversation_id mismatch: expected {sid!r}, got {parsed['conversation_id']!r}")
    if parsed["exists"] is False:
        raise EvidenceCliError(f"worker_session {sid} has no succeeded execution record in so-mcp")
    return True


def ensure_sqlite_db_readable(
    db_path: Path, *, worker_session: str | None = None, cfg: Mapping[str, Any] | None = None, requires_chatgpt_reviewer: bool = False,
) -> bool:
    if not (os.path.isfile(db_path) and os.access(db_path, os.R_OK)):
        if requires_chatgpt_reviewer:
            raise EvidenceCliError(
                f"session provenance DB is not readable at {db_path} (so-mcp read-only HTTP endpoint only exposes "
                "worker_session existence and does not expose request_json/result_json; ChatGPT reviewer slots require "
                "direct read access to work-items.sqlite3 or dual gemini review_provider)"
            )
        if worker_session and cfg is not None:
            try:
                if _check_worker_via_somcp_http(worker_session, cfg=cfg):
                    return False
            except EvidenceCliError as exc:
                raise EvidenceCliError(
                    f"session provenance DB is not readable at {db_path}; loopback HTTP provenance check failed: {exc}",
                    error_kind=exc.error_kind,
                ) from exc
        raise EvidenceCliError(
            f"session provenance DB is not readable at {db_path} (required for ChatGPT slot/worker verification; "
            "so-mcp work-items.sqlite3 uses WAL mode so svc-db-ro immutable=1 is unsafe — configure loopback "
            f"{EVIDENCE_CLI_SOMCP_PROVENANCE_URL_ENV} or run with direct read access / gemini review_provider)"
        )
    if worker_session:
        con: sqlite3.Connection | None = None
        try:
            con = sqlite3.connect(f"file:{_up.quote(str(Path(db_path).resolve()))}?mode=ro", uri=True, timeout=5.0)
            row = con.execute(
                "SELECT 1 FROM chatgpt_jobs WHERE conversation_id = ? AND operation = 'session.send' AND status = 'succeeded' LIMIT 1",
                (worker_session.strip(),),
            ).fetchone()
        except sqlite3.Error as exc:
            raise EvidenceCliError(f"session provenance DB read error at {db_path}: {exc}") from exc
        finally:
            if con is not None:
                con.close()
        if not row:
            raise EvidenceCliError(f"worker_session {worker_session.strip()} has no succeeded execution record in so-mcp")
    return True


def _verify_gemini_http_slots(
    ev_mod: Any, evidence: Mapping[str, str], head_sha: str, *, cfg: Mapping[str, Any], repo: str,
) -> Tuple[bool, str]:
    norm_p, p1, p2, p_err = ev_mod.resolve_reviewer_providers(
        evidence.get("review_provider"), evidence.get("reviewer_1_provider"), evidence.get("reviewer_2_provider"),
    )
    if norm_p is None or not (ev_mod.is_gemini_review_provider(p1) and ev_mod.is_gemini_review_provider(p2)):
        return False, p_err or "http provenance verifier only supports dual Gemini reviewer slots"
    pr_raw = str(evidence.get("pr_number") or "").strip()
    if not (pr_raw.isascii() and pr_raw.isdigit() and int(pr_raw, 10) > 0):
        return False, f"invalid pr_number {pr_raw!r}: expected positive integer"
    pr_num = int(pr_raw, 10)
    target_repo = str(evidence.get("repo") or "").strip() or repo
    clean_head = str(head_sha or "").strip().lower()
    for role in ("reviewer_1", "reviewer_2"):
        invoke_gemini_receipt_cmd("verify", {
            "review_id": str(evidence.get(role) or "").strip(),
            "repo": target_repo, "pr_number": pr_num, "head_sha": clean_head, "reviewer_slot": role,
            "expected_prompt_sha256": str(evidence.get(f"{role}_prompt_sha256") or "").strip(),
            "expected_reply_sha256": str(evidence.get(f"{role}_reply_sha256") or "").strip(),
            "inline_reply": str(evidence.get(f"{role}_reply") or ""),
        }, cfg=cfg)
    r1_d = str(evidence.get("reviewer_1_reply_sha256") or "").strip().lower()
    r2_d = str(evidence.get("reviewer_2_reply_sha256") or "").strip().lower()
    if r1_d and r2_d and r1_d == r2_d:
        return False, "reviewer_1 and reviewer_2 share identical reply_sha256 (duplicated review output)"
    return True, "ok"


def _make_http_session_verifier(
    ev_mod: Any, *, cfg: Mapping[str, Any], repo: str, worker_is_uuid: bool,
) -> Callable[[Dict[str, str], str], Tuple[bool, str]]:
    """Verify worker via so-mcp loopback HTTP endpoint and dual Gemini receipts via svc-gemini-receipts."""
    def _verify(evidence: Dict[str, str], head_sha: str) -> Tuple[bool, str]:
        try:
            if worker_is_uuid:
                _check_worker_via_somcp_http(str(evidence.get("worker_session") or ""), cfg=cfg)
            return _verify_gemini_http_slots(ev_mod, evidence, head_sha, cfg=cfg, repo=repo)
        except EvidenceCliError as exc:
            return False, str(exc)
    return _verify


def build_submit_payload(
    *, schema_version: int, head_sha: str, worker_session: str, reviewer_1: str, reviewer_2: str,
    acc1: str, acc2: str, pr_body: str, p1_text: str, r1_text: str, p2_text: str, r2_text: str,
    norm_p: str, p1: str, p2: str, g1: bool, g2: bool, all_comb: Sequence[str],
    integration_commit_sha: str | None = None,
    is_gemini_fn: Callable[[str], bool], sha256_fn: Callable[[str], str],
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema_version": schema_version, "head_sha": head_sha,
        "worker_session": worker_session.strip(), "reviewer_1": reviewer_1.strip(), "reviewer_2": reviewer_2.strip(),
        "reviewer_1_account": acc1, "reviewer_2_account": acc2, "verdict": "APPROVE_2X",
        "verified_pr_body_sha256": sha256_fn(pr_body),
        "reviewer_1_prompt_sha256": sha256_fn(p1_text), "reviewer_1_reply_sha256": sha256_fn(r1_text),
        "reviewer_2_prompt_sha256": sha256_fn(p2_text), "reviewer_2_reply_sha256": sha256_fn(r2_text),
        "reviewer_1_reply": r1_text, "reviewer_2_reply": r2_text,
    }
    if p1 != p2:
        payload["reviewer_1_provider"], payload["reviewer_2_provider"] = p1, p2
    elif is_gemini_fn(norm_p):
        payload["review_provider"] = norm_p
    if all_comb:
        payload["combine_with_commits"] = list(all_comb)
    if integration_commit_sha:
        payload["integration_commit_sha"] = integration_commit_sha
    return payload


def render_submit_comment(payload: Mapping[str, Any], repo: str, pr_number: int, max_bytes: int, render_marker_fn: Callable[[Mapping[str, Any]], str]) -> str:
    lines = [
        f"### Independent 2/2 Review Evidence ({repo} PR #{pr_number})", "",
        f"- Head SHA: {payload['head_sha']}", f"- Verdict: {payload['verdict']}",
        f"- Worker session: {payload['worker_session']}",
        f"- Reviewer 1: {payload['reviewer_1']} ({payload['reviewer_1_account']})",
        f"- Reviewer 2: {payload['reviewer_2']} ({payload['reviewer_2_account']})",
        f"- Verified PR body SHA256: {payload['verified_pr_body_sha256']}",
    ]
    if payload.get("integration_commit_sha"):
        lines.append(f"- Integration commit SHA: {payload['integration_commit_sha']}")
    if payload.get("combine_with_commits"):
        lines.append("- Combine with commits: " + ", ".join(payload["combine_with_commits"]))
    comment_body = "\n".join(lines + ["", render_marker_fn(payload)]) + "\n"
    if len(comment_body.encode("utf-8")) > max_bytes:
        raise EvidenceCliError(f"rendered comment size {len(comment_body.encode('utf-8'))} exceeds max_comment_bytes={max_bytes}")
    return comment_body


def _norm_sha_list(raw: Any) -> tuple[str, ...]:
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes, bytearray)):
        return ()
    return tuple(sorted({str(x).strip().lower() for x in raw if str(x or "").strip()}))


def evidence_payload_fingerprint(obj: Mapping[str, Any]) -> tuple[Any, ...]:
    """Canonical fingerprint across all critical review-evidence fields for strict idempotency."""
    raw_sv = obj.get("schema_version")
    try:
        sv: Any = int(raw_sv) if raw_sv is not None and not isinstance(raw_sv, bool) else raw_sv
    except (TypeError, ValueError):
        sv = str(raw_sv or "").strip()
    return (
        sv,
        str(obj.get("head_sha") or "").strip().lower(),
        str(obj.get("verified_pr_body_sha256") or "").strip().lower(),
        str(obj.get("worker_session") or "").strip(),
        str(obj.get("reviewer_1") or "").strip(),
        str(obj.get("reviewer_2") or "").strip(),
        str(obj.get("reviewer_1_account") or "").strip(),
        str(obj.get("reviewer_2_account") or "").strip(),
        str(obj.get("reviewer_1_prompt_sha256") or "").strip().lower(),
        str(obj.get("reviewer_1_reply_sha256") or "").strip().lower(),
        str(obj.get("reviewer_2_prompt_sha256") or "").strip().lower(),
        str(obj.get("reviewer_2_reply_sha256") or "").strip().lower(),
        str(obj.get("integration_commit_sha") or "").strip().lower(),
        _norm_sha_list(obj.get("combine_with_commits")),
        _norm_sha_list(obj.get("attests_commits")),
    )


def publish_submit_to_github(
    *, repo: str, pr_number: int, head_sha: str, payload: Mapping[str, Any], comment_body: str, pr_snap: Mapping[str, Any] | None,
    force_repost: bool, add_ready_label: bool, cfg: Mapping[str, Any], find_existing_fn: Callable[[Sequence[Any], str, int, str, Mapping[str, Any]], str | None],
) -> tuple[str, bool, bool]:
    existing = None if force_repost else find_existing_fn((pr_snap or {}).get("comments") or (), head_sha, pr_number, repo, payload)
    if existing:
        comment_url, skipped_idem = existing, True
    else:
        comment_url, skipped_idem = post_pr_comment_via_gh(repo, pr_number, comment_body, cfg=cfg), False
    label_added = False
    if add_ready_label:
        try:
            add_ready_for_release_label_via_gh(repo, pr_number, cfg=cfg)
            label_added = True
        except EvidenceCliError as exc:
            raise EvidenceCliError(f"comment published ({comment_url}) but failed to add ready-for-release label: {exc}; re-run with --skip-record-receipt to retry labeling without re-recording receipts", error_kind=exc.error_kind) from exc
    return comment_url, skipped_idem, label_added


def read_optional_commit_message(
    repo_dir: str, head_sha: str, commit_message_file: str | None, *, timeout: float,
) -> tuple[str | None, str]:
    if commit_message_file:
        try:
            return Path(commit_message_file).read_text(encoding="utf-8"), "file"
        except OSError as exc:
            raise EvidenceCliError(f"failed to read commit message file {commit_message_file!r}: {exc}") from exc
    proc = run_evidence_subprocess(["git", "show", "-s", "--format=%B", head_sha], cwd=repo_dir, timeout=timeout)
    if proc.returncode == 0:
        return proc.stdout, "git"
    return None, "unavailable"


def check_pr_body_static_hazards(pr_body: str) -> list[str]:
    """Static fail-closed checks on PR body: brace-expansion paths and unclosed HTML comments."""
    common_mod = _load_ci("release_train_common")
    no_fenced = common_mod._FENCED_CODE_RE.sub(" ", pr_body or "")
    errors = [f"CLAIM_BRACE_EXPANSION_UNSUPPORTED: expand brace path expression {m.group(0)!r}" for m in _PR_BODY_BRACE_PATH_RE.finditer(no_fenced) if "/" in m.group(0)]
    no_code, pos = common_mod._INLINE_CODE_RE.sub(" ", no_fenced), 0
    while (open_idx := no_code.find("<!--", pos)) != -1:
        close_idx = no_code.find("-->", open_idx + 4)
        if close_idx == -1:
            errors.append("unclosed HTML comment '<!--' detected in PR body")
            break
        pos = close_idx + 3
    return errors


def parse_attests_commit_refs(text: str) -> frozenset[str]:
    """Extract 40-char lowercase SHAs from Aimba-Attests-Commit trailers or attestation markers."""
    common_mod = _load_ci("release_train_common")
    cleaned = common_mod._INLINE_CODE_RE.sub(" ", common_mod._FENCED_CODE_RE.sub(" ", text or ""))
    found: set[str] = set()
    for grp in _ATTESTS_TRAILER_RE.findall(cleaned):
        found.update(tok.lower() for tok in re.split(r"[,\s]+", grp.strip()) if common_mod.HEX40_RE.fullmatch(tok))
    for block in _ATTESTS_HTML_RE.findall(cleaned):
        found.update(sha.lower() for sha in re.findall(r"(?<![0-9a-f])[0-9a-f]{40}(?![0-9a-f])", block, re.IGNORECASE))
    return frozenset(found)


def _check_trailer_subject(label: str, subject: str, comb_mod: Any, common_mod: Any, errors: list[str]) -> None:
    if comb_mod.has_combine_with_commit_marker(subject) or re.search(r"aimba-combine-with-commit\s*:", subject, re.I):
        errors.append(f"{label} must not contain Aimba-Combine-With-Commit marker")
    if parse_attests_commit_refs(subject) or re.search(r"aimba-attests-commit\s*:", subject, re.I):
        errors.append(f"{label} must not contain Aimba-Attests-Commit marker")


def _check_branch_commit_trailers(
    commit_msg: str, pr_comb: frozenset[str], pr_att: frozenset[str], comb_mod: Any, common_mod: Any, errors: list[str],
) -> None:
    _check_trailer_subject("commit subject", (commit_msg.splitlines() or [""])[0], comb_mod, common_mod, errors)
    if comb_mod.has_combine_with_commit_marker(commit_msg):
        cm_comb = comb_mod.parse_combine_with_commit_refs(commit_msg)
        if not cm_comb:
            errors.append("commit %B contains malformed Aimba-Combine-With-Commit marker")
        elif cm_comb != pr_comb:
            errors.append(f"commit %B Aimba-Combine-With-Commit mismatch with PR body (pr={sorted(pr_comb)}, commit={sorted(cm_comb)})")
    cm_att = parse_attests_commit_refs(commit_msg)
    if cm_att or re.search(r"aimba-attests-commit\s*:", commit_msg, re.I):
        if not cm_att:
            errors.append("commit %B contains malformed Aimba-Attests-Commit marker")
        elif cm_att != pr_att:
            errors.append(f"commit %B Aimba-Attests-Commit mismatch with PR body (pr={sorted(pr_att)}, commit={sorted(cm_att)})")


def validate_pr_body_and_commit_trailers(
    pr_body: str, commit_msg: str | None, *, pr_title: str = "", repo_dir: str, cfg: Mapping[str, Any],
) -> tuple[tuple[str, ...], tuple[str, ...], list[str]]:
    """Extract and validate Combine/Attests trailers, static body hazards, and optional target preflight."""
    comb_mod = _load_ci("_release_train_combine_commit")
    common_mod = _load_ci("release_train_common")
    errors: list[str] = list(check_pr_body_static_hazards(pr_body))
    has_comb = comb_mod.has_combine_with_commit_marker(pr_body)
    pr_comb = comb_mod.parse_combine_with_commit_refs(pr_body) if has_comb else frozenset()
    if has_comb and not pr_comb:
        errors.append("PR body contains malformed Aimba-Combine-With-Commit marker (strict 40-char SHAs required)")
    if len(pr_comb) > comb_mod.MAX_COMBINE_UNIT_COMMITS - 1:
        errors.append(f"Aimba-Combine-With-Commit count {len(pr_comb)} exceeds limit {comb_mod.MAX_COMBINE_UNIT_COMMITS - 1}")
    pr_att = parse_attests_commit_refs(pr_body)
    if not pr_att and re.search(r"aimba-attests-commit\s*:", pr_body, re.I):
        errors.append("PR body contains malformed Aimba-Attests-Commit marker (strict 40-char SHAs required)")
    if pr_title:
        _check_trailer_subject("PR title", pr_title, comb_mod, common_mod, errors)
    squash_msg = f"{pr_title}\n\n{pr_body}"
    sq_comb = comb_mod.parse_combine_with_commit_refs(squash_msg) if comb_mod.has_combine_with_commit_marker(squash_msg) else frozenset()
    if sq_comb != pr_comb:
        errors.append(f"pre-merge squash %B Aimba-Combine-With-Commit mismatch with PR body (pr={sorted(pr_comb)}, squash={sorted(sq_comb)})")
    sq_att = parse_attests_commit_refs(squash_msg)
    if (pr_att or sq_att) and sq_att != pr_att:
        errors.append(f"pre-merge squash %B Aimba-Attests-Commit mismatch with PR body (pr={sorted(pr_att)}, squash={sorted(sq_att)})")
    if commit_msg is not None:
        _check_branch_commit_trailers(commit_msg, pr_comb, pr_att, comb_mod, common_mod, errors)
    if cfg.get("enable_target_preflight"):
        ok_t, t_err = run_target_pr_body_claims_check(repo_dir, pr_body, timeout=float(cfg["subprocess_timeout_s"]))
        if not ok_t:
            errors.append(t_err)
    return tuple(sorted(pr_comb)), tuple(sorted(pr_att)), errors


def _check_prompts_bindings(
    ev_mod: Any, prompts: Sequence[Tuple[str, str, str]], clean_sha: str, pr_number: int,
    clean_repo: str, combine_shas: Sequence[str], errors: list[str], *, integration_sha: Optional[str] = None,
) -> None:
    ledger = _load_ci("release_train_receipt_ledger")
    for role, sid, text in prompts:
        if not isinstance(text, str) or not text.strip():
            errors.append(f"{role} prompt is empty")
            continue
        low = text.lower()
        if clean_sha not in low and (not integration_sha or integration_sha not in low):
            errors.append(f"{role} {sid} prompt is not bound to head {clean_sha[:12]}")
        ok_b, b_err = ev_mod.validate_reviewer_prompt_bindings(text, role=role, sid=sid, pr_number=pr_number, repo=clean_repo)
        if not ok_b:
            errors.append(b_err)
        ok_c, c_err = ledger.validate_combine_prompt_bindings(text, combine_shas, role=role, sid=sid)
        if not ok_c:
            errors.append(c_err)


def run_evidence_prompt_check(
    *, repo: str, pr_number: int, head_sha: Optional[str] = None, repo_dir: str = ".",
    pr_body_text: Optional[str] = None, commit_message_file: Optional[str] = None, prompts: Sequence[str] = (),
    worker_session: Optional[str] = None, reviewer_1: Optional[str] = None, reviewer_2: Optional[str] = None,
    review_provider: Optional[str] = None, reviewer_1_provider: Optional[str] = None, reviewer_2_provider: Optional[str] = None,
) -> Dict[str, Any]:
    ev_mod = _load_ci("release_train_evidence")
    cfg = load_evidence_cli_config()
    clean_repo = ev_mod.validate_repo_slug(repo)
    if not clean_repo or isinstance(pr_number, bool) or pr_number <= 0:
        raise EvidenceCliError(f"invalid repo={repo!r} or pr_number={pr_number!r}")
    pr_snap = fetch_pr_snapshot_via_gh(clean_repo, pr_number, cfg=cfg) if pr_body_text is None else None
    pr_body = pr_body_text if pr_body_text is not None else str((pr_snap or {}).get("body") or "")
    clean_sha = resolve_cli_head_sha(head_sha, repo_dir, pr_snap, float(cfg["subprocess_timeout_s"]))
    cm_text, cm_src = read_optional_commit_message(repo_dir, clean_sha, commit_message_file, timeout=float(cfg["subprocess_timeout_s"]))
    pr_comb, pr_att, errors = validate_pr_body_and_commit_trailers(pr_body, cm_text, pr_title=str((pr_snap or {}).get("title") or ""), repo_dir=repo_dir, cfg=cfg)
    prompt_items, warnings = [(f"prompt_{i + 1}", f"slot-{i + 1}", p) for i, p in enumerate(prompts)], []
    _check_prompts_bindings(ev_mod, prompt_items, clean_sha, pr_number, clean_repo, pr_comb, errors)
    if worker_session is not None:
        norm_p, p1, p2, p_err = ev_mod.resolve_reviewer_providers(review_provider, reviewer_1_provider, reviewer_2_provider)
        if norm_p is None:
            errors.append(p_err)
        else:
            ok_w, w_err = ev_mod.validate_canonical_worker_session(worker_session, allow_chatgpt_uuid=True)
            if not ok_w:
                errors.append(w_err)
            elif ev_mod.UUID_SESSION_RE.fullmatch(worker_session.strip()):
                warnings.append("pure UUID worker_session is only valid for a ChatGPT worker with a succeeded session.send record in so-mcp")
            if reviewer_1 is not None and reviewer_2 is not None:
                ok_ids, id_err, _ = ev_mod.validate_session_ids(worker_session, reviewer_1, reviewer_2, review_provider=norm_p, reviewer_1_provider=p1, reviewer_2_provider=p2)
                if not ok_ids:
                    errors.append(id_err)
    return {
        "ok": not errors, "repo": clean_repo, "pr_number": pr_number, "head_sha": clean_sha,
        "commit_message_source": cm_src, "combine_with_commits": list(pr_comb), "attests_commits": list(pr_att),
        "verified_pr_body_sha256": ev_mod.sha256_text(pr_body), "prompts_checked": len(prompts),
        "warnings": warnings, "errors": errors,
    }


def _find_existing_valid_evidence_url(
    comments: Sequence[Any], head_sha: str, pr_number: int, repo: str, expected_payload: Mapping[str, Any],
) -> Optional[str]:
    ev_mod = _load_ci("release_train_evidence")
    target_fp = evidence_payload_fingerprint(expected_payload)
    int_sha = str(expected_payload.get("integration_commit_sha") or "").strip() or None
    for item in reversed(comments or ()):
        body, matched = ev_mod._comment_body(item), {}
        if body and ev_mod.verify_review_evidence(
            [body], head_sha, pr_number=pr_number, repo=repo, integration_commit_sha=int_sha,
            min_schema_version=ev_mod.LATEST_EVIDENCE_SCHEMA_VERSION, verified_marker_out=matched,
        )[0] and evidence_payload_fingerprint(matched) == target_fp:
            return str(item.get("url") or "existing_comment") if isinstance(item, Mapping) else "existing_comment"
    return None


def _validate_submit_identities(
    ev_mod: Any, *, repo: str, pr_number: int, worker_session: str, reviewer_1: str, reviewer_2: str,
    reviewer_1_account: str, reviewer_2_account: str, review_provider: Optional[str],
    reviewer_1_provider: Optional[str], reviewer_2_provider: Optional[str],
) -> Tuple[str, str, str, str, str, str, bool, bool, bool]:
    clean_repo = ev_mod.validate_repo_slug(repo)
    if not clean_repo or isinstance(pr_number, bool) or pr_number <= 0:
        raise EvidenceCliError(f"invalid repo={repo!r} or pr_number={pr_number!r}")
    acc1, acc2 = (reviewer_1_account or "").strip(), (reviewer_2_account or "").strip()
    if not acc1 or not acc2 or acc1.casefold() == acc2.casefold():
        raise EvidenceCliError("reviewer_1_account and reviewer_2_account must be non-empty and distinct")
    norm_p, p1, p2, p_err = ev_mod.resolve_reviewer_providers(review_provider, reviewer_1_provider, reviewer_2_provider)
    if norm_p is None or p1 is None or p2 is None:
        raise EvidenceCliError(f"invalid review_provider: {p_err}")
    g1, g2 = ev_mod.is_gemini_review_provider(p1), ev_mod.is_gemini_review_provider(p2)
    ok_w, w_err = ev_mod.validate_canonical_worker_session(worker_session, allow_chatgpt_uuid=True)
    if not ok_w:
        raise EvidenceCliError(w_err)
    ok_ids, id_err, worker_is_uuid = ev_mod.validate_session_ids(
        worker_session, reviewer_1, reviewer_2, review_provider=norm_p, reviewer_1_provider=p1, reviewer_2_provider=p2,
    )
    if not ok_ids:
        raise EvidenceCliError(id_err)
    return clean_repo, acc1, acc2, norm_p, p1, p2, g1, g2, worker_is_uuid


def _validate_submit_slots(
    ev_mod: Any, *, slots: Sequence[Tuple[str, str, str, str, str]], clean_sha: str, clean_int: Optional[str],
    pr_number: int, clean_repo: str, all_comb: Sequence[str], body_errs: list[str],
) -> None:
    _check_prompts_bindings(ev_mod, [(r, s, prm) for r, s, _, prm, _ in slots], clean_sha, pr_number, clean_repo, all_comb, body_errs, integration_sha=clean_int)
    for role, _, _, _, rep in slots:
        ok_v, v_err = ev_mod.parse_strict_final_verdict(rep)
        if not ok_v:
            body_errs.append(f"{role} strict verdict check failed: {v_err}")
    if ev_mod.sha256_text(slots[0][4]) == ev_mod.sha256_text(slots[1][4]):
        body_errs.append("reviewer_1 and reviewer_2 share identical reply_sha256")
    if body_errs:
        raise EvidenceCliError("; ".join(body_errs))


def _verify_submit_head_matches_remote(
    pr_snap: Mapping[str, Any] | None, clean_sha: str, clean_int: Optional[str], *, apply: bool
) -> None:
    if not apply or clean_int or not isinstance(pr_snap, Mapping):
        return
    remote_head = str(pr_snap.get("headRefOid") or "").strip().lower()
    if remote_head and remote_head != clean_sha.lower():
        raise EvidenceCliError(f"head_sha mismatch against remote PR headRefOid: local={clean_sha} remote={remote_head}")


def run_evidence_submit(
    *, repo: str, pr_number: int, head_sha: Optional[str], repo_dir: str, worker_session: str, reviewer_1: str, reviewer_2: str,
    reviewer_1_account: str, reviewer_2_account: str, reviewer_1_prompt: Optional[str], reviewer_1_reply: Optional[str],
    reviewer_2_prompt: Optional[str], reviewer_2_reply: Optional[str], review_provider: Optional[str], reviewer_1_provider: Optional[str],
    reviewer_2_provider: Optional[str], pr_body_text: Optional[str], commit_message_file: Optional[str], combine_with_commits: Sequence[str],
    integration_commit_sha: Optional[str], db_path: Path, apply: bool = False, add_ready_label: bool = False,
    skip_record_receipt: bool = False, force_repost: bool = False,
) -> Dict[str, Any]:
    ev_mod = _load_ci("release_train_evidence")
    cfg = load_evidence_cli_config()
    clean_repo, acc1, acc2, norm_p, p1, p2, g1, g2, worker_is_uuid = _validate_submit_identities(
        ev_mod, repo=repo, pr_number=pr_number, worker_session=worker_session, reviewer_1=reviewer_1, reviewer_2=reviewer_2,
        reviewer_1_account=reviewer_1_account, reviewer_2_account=reviewer_2_account, review_provider=review_provider,
        reviewer_1_provider=reviewer_1_provider, reviewer_2_provider=reviewer_2_provider,
    )
    pr_snap = fetch_pr_snapshot_via_gh(clean_repo, pr_number, cfg=cfg) if (pr_body_text is None or apply) else None
    pr_body = verify_pr_body_matches_remote(pr_body_text, pr_snap, apply=apply, sha256_fn=ev_mod.sha256_text)
    clean_sha = resolve_cli_head_sha(head_sha, repo_dir, pr_snap, float(cfg["subprocess_timeout_s"]))
    clean_int = resolve_cli_head_sha(integration_commit_sha, repo_dir, None, float(cfg["subprocess_timeout_s"]), field_name="integration_commit_sha") if (integration_commit_sha and integration_commit_sha.strip()) else None
    _verify_submit_head_matches_remote(pr_snap, clean_sha, clean_int, apply=apply)
    cm_text, _ = read_optional_commit_message(repo_dir, clean_sha, commit_message_file, timeout=float(cfg["subprocess_timeout_s"]))
    pr_comb, _, body_errs = validate_pr_body_and_commit_trailers(pr_body, cm_text, pr_title=str((pr_snap or {}).get("title") or ""), repo_dir=repo_dir, cfg=cfg)
    all_comb = merge_and_validate_combine_commits(pr_comb, combine_with_commits)
    slots = build_validated_submit_slots(reviewer_1, p1, reviewer_1_prompt, reviewer_1_reply, reviewer_2, p2, reviewer_2_prompt, reviewer_2_reply)
    _validate_submit_slots(ev_mod, slots=slots, clean_sha=clean_sha, clean_int=clean_int, pr_number=pr_number, clean_repo=clean_repo, all_comb=all_comb, body_errs=body_errs)
    check_gemini_receipt_head_sha_protocol(slots, head_sha=clean_sha, integration_sha=clean_int, apply=apply, skip_record=skip_record_receipt, is_gemini_fn=ev_mod.is_gemini_review_provider)
    payload = build_submit_payload(
        schema_version=ev_mod.LATEST_EVIDENCE_SCHEMA_VERSION, head_sha=clean_sha, worker_session=worker_session, reviewer_1=reviewer_1, reviewer_2=reviewer_2,
        acc1=acc1, acc2=acc2, pr_body=pr_body, p1_text=slots[0][3], r1_text=slots[0][4], p2_text=slots[1][3], r2_text=slots[1][4],
        norm_p=norm_p, p1=p1, p2=p2, g1=g1, g2=g2, all_comb=all_comb, integration_commit_sha=clean_int,
        is_gemini_fn=ev_mod.is_gemini_review_provider, sha256_fn=ev_mod.sha256_text,
    )
    comment_body = render_submit_comment(payload, clean_repo, pr_number, int(cfg["max_comment_bytes"]), ev_mod.render_review_evidence_marker)
    ok_ev, ev_err = ev_mod.verify_review_evidence([comment_body], clean_sha, session_verifier=None, pr_number=pr_number, repo=clean_repo, integration_commit_sha=clean_int, min_schema_version=ev_mod.LATEST_EVIDENCE_SCHEMA_VERSION)
    if not ok_ev:
        raise EvidenceCliError(f"local verify_review_evidence failed: {ev_err}")
    if cfg["enable_target_preflight"]:
        ok_tb, tb_err = run_target_boarding_preflight_check(repo_dir, payload, timeout=float(cfg["subprocess_timeout_s"]))
        if not ok_tb:
            raise EvidenceCliError(tb_err)
    needs_sqlite = (not (g1 and g2)) or worker_is_uuid
    db_direct_readable = ensure_sqlite_db_readable(
        db_path, worker_session=worker_session if worker_is_uuid else None, cfg=cfg,
        requires_chatgpt_reviewer=not (g1 and g2),
    ) if needs_sqlite else True
    receipt_state = handle_gemini_receipts(slots=slots, repo=clean_repo, pr_number=pr_number, head_sha=clean_sha, apply=apply, skip_record=skip_record_receipt, cfg=cfg, is_gemini_fn=ev_mod.is_gemini_review_provider, sha256_fn=ev_mod.sha256_text)
    sv = (
        (ev_mod.make_sqlite_session_verifier(db_path, repo=clean_repo) if db_direct_readable else _make_http_session_verifier(ev_mod, cfg=cfg, repo=clean_repo, worker_is_uuid=worker_is_uuid))
        if (needs_sqlite and (apply or skip_record_receipt or not (g1 or g2))) else None
    )
    if sv is not None:
        ok_sv, sv_err = ev_mod.verify_review_evidence([comment_body], clean_sha, session_verifier=sv, pr_number=pr_number, repo=clean_repo, integration_commit_sha=clean_int, min_schema_version=ev_mod.LATEST_EVIDENCE_SCHEMA_VERSION)
        if not ok_sv:
            raise EvidenceCliError(f"local verify_review_evidence failed: {sv_err}")
    comment_url, skipped_idem, label_added = (
        publish_submit_to_github(
            repo=clean_repo, pr_number=pr_number, head_sha=clean_sha, payload=payload, comment_body=comment_body,
            pr_snap=pr_snap, force_repost=force_repost, add_ready_label=add_ready_label, cfg=cfg,
            find_existing_fn=_find_existing_valid_evidence_url,
        )
        if apply else ("", False, False)
    )
    return {
        "ok": True, "dry_run": not apply, "published": apply, "comment_skipped_idempotent": skipped_idem,
        "label_added": label_added, "receipt_state": receipt_state, "repo": clean_repo, "pr_number": pr_number,
        "head_sha": clean_sha, "comment_url": comment_url, "payload": payload, "comment_body": comment_body,
    }


def _build_evidence_subcommand_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="publish_review_evidence.py")
    sub = p.add_subparsers(dest="subcommand", required=True)
    pc = sub.add_parser("prompt-check", help="Zero-side-effect pre-review prompt, trailer, and PR body check.")
    for flag, kw in (
        ("--repo", {"required": True}), ("--pr", {"type": int, "required": True, "dest": "pr_number"}),
        ("--head-sha", {"default": None}), ("--pr-body-file", {"default": None}),
        ("--prompt-file", {"action": "append", "default": [], "dest": "prompt_files"}),
        ("--repo-dir", {"default": "."}), ("--commit-message-file", {"default": None}),
        ("--worker-session", {"default": None}), ("--reviewer-1", {"default": None}), ("--reviewer-2", {"default": None}),
        ("--review-provider", {"default": None}), ("--reviewer-1-provider", {"default": None}), ("--reviewer-2-provider", {"default": None}),
        ("--json", {"action": "store_true", "dest": "as_json"}),
    ):
        pc.add_argument(flag, **kw)
    sb = sub.add_parser("submit", help="Record/verify receipts, render Schema V2 evidence, and optionally publish (--apply).")
    for flag, kw in (
        ("--repo", {"required": True}), ("--pr", {"type": int, "required": True, "dest": "pr_number"}),
        ("--head-sha", {"default": None}), ("--repo-dir", {"default": "."}),
        ("--worker-session", {"required": True}), ("--reviewer-1", {"required": True}), ("--reviewer-2", {"required": True}),
        ("--reviewer-1-account", {"required": True}), ("--reviewer-2-account", {"required": True}),
        ("--reviewer-1-prompt-file", {"default": None}), ("--reviewer-1-reply-file", {"default": None}),
        ("--reviewer-2-prompt-file", {"default": None}), ("--reviewer-2-reply-file", {"default": None}),
        ("--review-provider", {"default": None}), ("--reviewer-1-provider", {"default": None}), ("--reviewer-2-provider", {"default": None}),
        ("--pr-body-file", {"default": None}), ("--commit-message-file", {"default": None}),
        ("--combine-with-commit", {"action": "append", "default": [], "dest": "combine_with_commits"}),
        ("--integration-commit-sha", {"default": None}), ("--session-db", {"default": EXPECTED_SESSION_DB}),
        ("--apply", {"action": "store_true"}), ("--add-ready-label", {"action": "store_true"}),
        ("--skip-record-receipt", {"action": "store_true"}), ("--force-repost", {"action": "store_true"}),
        ("--json", {"action": "store_true", "dest": "as_json"}),
    ):
        sb.add_argument(flag, **kw)
    return p


def _read_opt_utf8(path_str: str | None) -> str | None:
    if not path_str:
        return None
    try:
        return Path(path_str).read_text(encoding="utf-8")
    except OSError as exc:
        raise EvidenceCliError(f"failed to read {path_str!r}: {exc}") from exc


def main_evidence_subcommand(argv: Sequence[str]) -> int:
    """Entrypoint for `publish_review_evidence.py prompt-check|submit` under ShutdownSignalGuard."""
    args = _build_evidence_subcommand_parser().parse_args(list(argv))
    sg_mod = _load_ci("release_train_signal_guard")
    try:
        with sg_mod.ShutdownSignalGuard(cleanup_budget_seconds=10.0, child_terminate_grace_seconds=2.0):
            if args.subcommand == "prompt-check":
                prompts = [_read_opt_utf8(fp) or "" for fp in args.prompt_files]
                res = run_evidence_prompt_check(
                    repo=args.repo, pr_number=args.pr_number, head_sha=args.head_sha, repo_dir=args.repo_dir,
                    pr_body_text=_read_opt_utf8(args.pr_body_file), commit_message_file=args.commit_message_file,
                    prompts=prompts, worker_session=args.worker_session, reviewer_1=args.reviewer_1, reviewer_2=args.reviewer_2,
                    review_provider=args.review_provider, reviewer_1_provider=args.reviewer_1_provider, reviewer_2_provider=args.reviewer_2_provider,
                )
            else:
                res = run_evidence_submit(
                    repo=args.repo, pr_number=args.pr_number, head_sha=args.head_sha, repo_dir=args.repo_dir,
                    worker_session=args.worker_session, reviewer_1=args.reviewer_1, reviewer_2=args.reviewer_2,
                    reviewer_1_account=args.reviewer_1_account, reviewer_2_account=args.reviewer_2_account,
                    reviewer_1_prompt=_read_opt_utf8(args.reviewer_1_prompt_file), reviewer_1_reply=_read_opt_utf8(args.reviewer_1_reply_file),
                    reviewer_2_prompt=_read_opt_utf8(args.reviewer_2_prompt_file), reviewer_2_reply=_read_opt_utf8(args.reviewer_2_reply_file),
                    review_provider=args.review_provider, reviewer_1_provider=args.reviewer_1_provider, reviewer_2_provider=args.reviewer_2_provider,
                    pr_body_text=_read_opt_utf8(args.pr_body_file), commit_message_file=args.commit_message_file,
                    combine_with_commits=args.combine_with_commits, integration_commit_sha=args.integration_commit_sha,
                    db_path=Path(args.session_db), apply=args.apply, add_ready_label=args.add_ready_label,
                    skip_record_receipt=args.skip_record_receipt, force_repost=args.force_repost,
                )
    except sg_mod.RunCancelledError as exc:
        err = {"ok": False, "error_kind": "cancelled_by_signal", "error": str(exc)}
        print(json.dumps(err, ensure_ascii=False) if args.as_json else f"ERROR [cancelled_by_signal]: {exc}", file=sys.stderr)
        return 143
    except EvidenceCliError as exc:
        err = {"ok": False, "error_kind": exc.error_kind, "error": str(exc)}
        print(json.dumps(err, ensure_ascii=False) if args.as_json else f"ERROR [{exc.error_kind}]: {exc}", file=sys.stderr)
        return 1
    if args.as_json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    elif args.subcommand == "prompt-check":
        status = "OK" if res["ok"] else "FAILED"
        print(f"prompt-check {status} for {res['repo']} PR #{res['pr_number']} ({res['head_sha'][:12]})")
        for warn_msg in res.get("warnings", ()):
            print(f"  WARN: {warn_msg}", file=sys.stderr)
        for err_msg in res.get("errors", ()):
            print(f"  - {err_msg}", file=sys.stderr)
    else:
        mode = "APPLIED" if res.get("published") else "DRY-RUN"
        print(f"submit {mode} for {res['repo']} PR #{res['pr_number']} ({res['head_sha'][:12]}){': ' + res['comment_url'] if res.get('comment_url') else ''}")
    return 0 if res.get("ok") else 1

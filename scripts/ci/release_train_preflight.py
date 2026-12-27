#!/usr/bin/env python3
"""Preflight checks, /tmp threshold, hygiene cleanup, and CI contract guard."""
from __future__ import annotations

import argparse, contextlib, fcntl, importlib, json, math, os, re, shutil, sqlite3, sys, tempfile, time
import urllib.parse as _up, urllib.request as _ur
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Sequence

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

CST = timezone(timedelta(hours=8))
DEFAULT_TMP_MIN_FREE_MB, DEFAULT_READYZ_TIMEOUT_SECONDS, DEFAULT_STALE_TMP_AGE_SECONDS = 512, 5.0, 86400.0
STAGING_PREFIX = "release-staging/"
_STAGING_DATE_RE = re.compile(r"^release-staging/(?:split-)?(\d{4}-\d{2}-\d{2})(?:-|$)")
_HEX_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_HEALTHY = frozenset({"ok", "ready", "healthy"})
_HYGIENE_MODES = frozenset({"off", "warn", "prune"})
_LOOPBACK = frozenset({"127.0.0.1", "localhost", "::1"})
EXPECTED_BASELINE_DIGEST_PATH = "/var/lib/aimba/baseline_digest.md"
EXPECTED_LOCK_FILE = "/var/lib/aimba-release-train/release-train.lock"
EXPECTED_SESSION_DB = "/var/lib/so-mcp/work-items.sqlite3"
DEFAULT_EVIDENCE_CLI_RECEIPT_CMD = "/usr/local/sbin/svc-gemini-receipts"
EVIDENCE_CLI_SUBPROCESS_TIMEOUT_S_ENV = "AIMBA_EVIDENCE_CLI_SUBPROCESS_TIMEOUT_S"
EVIDENCE_CLI_GH_MAX_RETRIES_ENV = "AIMBA_EVIDENCE_CLI_GH_MAX_RETRIES"
EVIDENCE_CLI_RECEIPT_CMD_ENV = "AIMBA_EVIDENCE_CLI_RECEIPT_CMD"
EVIDENCE_CLI_USE_SUDO_ENV = "AIMBA_EVIDENCE_CLI_USE_SUDO"
EVIDENCE_CLI_ENABLE_TARGET_PREFLIGHT_ENV = "AIMBA_EVIDENCE_CLI_ENABLE_TARGET_PREFLIGHT"
EVIDENCE_CLI_MAX_COMMENT_BYTES_ENV = "AIMBA_EVIDENCE_CLI_MAX_COMMENT_BYTES"


class PreflightContractError(RuntimeError):
    pass


class EvidenceCliError(RuntimeError):
    """Fail-Closed CLI error carrying structured error_kind (validation vs transient GitHub)."""

    def __init__(self, message: str, *, error_kind: str = "evidence_validation_error") -> None:
        super().__init__(message)
        self.error_kind = error_kind


def load_evidence_cli_config(env: Mapping[str, str] | None = None) -> dict[str, Any]:
    """Parse bounded env vars for publish_review_evidence prompt-check / submit (fail-closed)."""
    rt_mod = _load_ci("_release_train_turbo_runtime")
    parse_int = rt_mod.parse_bounded_int_env
    em = os.environ if env is None else env
    try:
        timeout_s = parse_int(EVIDENCE_CLI_SUBPROCESS_TIMEOUT_S_ENV, 60, min_value=5, max_value=300, env=em)
        gh_retries = parse_int(EVIDENCE_CLI_GH_MAX_RETRIES_ENV, 3, min_value=0, max_value=5, env=em)
        use_sudo = parse_int(EVIDENCE_CLI_USE_SUDO_ENV, 1, min_value=0, max_value=1, env=em)
        enable_target = parse_int(EVIDENCE_CLI_ENABLE_TARGET_PREFLIGHT_ENV, 1, min_value=0, max_value=1, env=em)
        max_bytes = parse_int(EVIDENCE_CLI_MAX_COMMENT_BYTES_ENV, 65536, min_value=4096, max_value=262144, env=em)
        relax_raw = em.get("AIMBA_VERDICT_RELAX_HYPHEN_TECH_TERMS")
        if relax_raw is not None and relax_raw.strip() not in ("", "0", "1"):
            raise ValueError(f"AIMBA_VERDICT_RELAX_HYPHEN_TECH_TERMS must be '0' or '1', got {relax_raw!r}")
    except ValueError as exc:
        raise EvidenceCliError(f"invalid evidence CLI env config: {exc}") from exc
    receipt_cmd = (em.get(EVIDENCE_CLI_RECEIPT_CMD_ENV) or DEFAULT_EVIDENCE_CLI_RECEIPT_CMD).strip()
    if not receipt_cmd or not Path(receipt_cmd).is_absolute():
        raise EvidenceCliError(
            f"invalid {EVIDENCE_CLI_RECEIPT_CMD_ENV}={receipt_cmd!r}: must be a non-empty absolute path"
        )
    return {
        "subprocess_timeout_s": timeout_s,
        "gh_max_retries": gh_retries,
        "receipt_cmd": receipt_cmd,
        "use_sudo": bool(use_sudo),
        "enable_target_preflight": bool(enable_target),
        "max_comment_bytes": max_bytes,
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
            # exact, already-valid receipt verifies cleanly. Missing or invalid receipts fall through
            # to record-pr-review followed by mandatory post-record verify.
            try:
                invoke_gemini_receipt_cmd("verify", verify_req, cfg=cfg)
                continue
            except EvidenceCliError:
                pass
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


def ensure_sqlite_db_readable(db_path: Path, *, worker_session: str | None = None) -> None:
    if not (os.path.isfile(db_path) and os.access(db_path, os.R_OK)):
        raise EvidenceCliError(f"session provenance DB is not readable at {db_path} (required for ChatGPT slot/worker verification)")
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


_PR_BODY_BRACE_PATH_RE = re.compile(r"(?:[A-Za-z0-9_.-]+/)*\{[A-Za-z0-9_.-]+(?:,[A-Za-z0-9_.-]+)+\}(?:/[A-Za-z0-9_./-]+)?")
_ATTESTS_TRAILER_RE = re.compile(r"(?im)^Aimba-Attests-Commit:\s*([0-9a-fA-F,\s]+?)\s*$")
_ATTESTS_HTML_RE = re.compile(r"<!--\s*aimba-retroactive-attestation\b[^>]*?-->", re.IGNORECASE | re.DOTALL)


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
    # Align with owner_gate pre-merge squash %B = f"{pr_title}\n\n{pr_body}".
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
    ev_mod = _load_ci("release_train_evidence")
    sg_mod = _load_ci("release_train_signal_guard")
    try:
        with sg_mod.ShutdownSignalGuard(cleanup_budget_seconds=10.0, child_terminate_grace_seconds=2.0):
            if args.subcommand == "prompt-check":
                prompts = [_read_opt_utf8(fp) or "" for fp in args.prompt_files]
                res = ev_mod.run_evidence_prompt_check(
                    repo=args.repo, pr_number=args.pr_number, head_sha=args.head_sha, repo_dir=args.repo_dir,
                    pr_body_text=_read_opt_utf8(args.pr_body_file), commit_message_file=args.commit_message_file,
                    prompts=prompts, worker_session=args.worker_session, reviewer_1=args.reviewer_1, reviewer_2=args.reviewer_2,
                    review_provider=args.review_provider, reviewer_1_provider=args.reviewer_1_provider, reviewer_2_provider=args.reviewer_2_provider,
                )
            else:
                res = ev_mod.run_evidence_submit(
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


@dataclass(frozen=True)
class PreflightReport:
    tmp_dir: str; tmp_free_mb: int; tmp_min_free_mb: int
    baseline_checked: bool; readyz_checked: bool; readyz_url: str; required_env_checked: tuple[str, ...]


@dataclass(frozen=True)
class StagingHygieneReport:
    active_branches: tuple[str, ...]; stale_branches: tuple[str, ...]
    deleted_branches: tuple[str, ...]; failed_deletions: tuple[str, ...]


@dataclass(frozen=True)
class TempCleanupReport:
    removed: tuple[str, ...]; skipped: tuple[str, ...]; failed: tuple[str, ...]


def _fail(msg: str) -> PreflightContractError: return PreflightContractError(f"Fail-Closed preflight: {msg}")

def _parse_pos(raw: str, name: str, cast: Callable[[str], Any]) -> Any:
    try:
        val = cast((raw or "").strip())
    except ValueError as exc:
        raise _fail(f"invalid {name}={raw!r}") from exc
    if not math.isfinite(val) or val <= 0:
        raise _fail(f"invalid {name}={val}")
    return val

def parse_positive_int(raw: str, *, name: str) -> int: return int(_parse_pos(raw, name, int))

def parse_positive_float(raw: str, *, name: str) -> float: return float(_parse_pos(raw, name, float))

def _parse_http_url(raw: str, label: str) -> _up.SplitResult:
    p = _up.urlsplit((raw or "").strip())
    if p.scheme not in ("http", "https") or not (p.netloc and p.hostname):
        raise _fail(f"invalid {label}: {raw!r}")
    return p

def _validate_opt_env(env: Mapping[str, str]) -> None:
    for k in ("AIMBA_TMP_MIN_FREE_MB", "AIMBA_BASELINE_MAX_AGE_SECONDS"):
        if env.get(k, "").strip(): parse_positive_int(env[k], name=k)
    rt = "AIMBA_SO_MCP_READYZ_TIMEOUT_SECONDS"
    if env.get(rt, "").strip(): parse_positive_float(env[rt], name=rt)
    u = env.get("AIMBA_SO_MCP_READYZ_URL", "").strip()
    if u: _parse_http_url(u, "AIMBA_SO_MCP_READYZ_URL")
    m = env.get("AIMBA_STAGING_HYGIENE_MODE", "").strip().lower()
    if m and m not in _HYGIENE_MODES: raise _fail(f"invalid AIMBA_STAGING_HYGIENE_MODE={m!r}")

def validate_required_env_vars(env: Mapping[str, str], *, required_vars: Sequence[str] = ()) -> tuple[str, ...]:
    names = [str(v).strip() for v in required_vars if str(v).strip()]
    extra = env.get("AIMBA_REQUIRED_ENV_VARS", "").strip()
    if extra:
        names.extend(t.strip() for t in extra.split(",") if t.strip())
    checked = sorted(set(names))
    missing = [k for k in checked if not env.get(k, "").strip()]
    if missing:
        raise _fail(f"missing required env var(s): {', '.join(missing)}")
    _validate_opt_env(env)
    return tuple(checked)

def check_tmp_free_space(
    tmp_dir: str | None = None, *, min_free_mb: int | None = None,
    env: Mapping[str, str] | None = None, disk_usage_fn: Callable[[str], Any] = shutil.disk_usage,
) -> tuple[str, int, int]:
    em = env if env is not None else os.environ
    target = (tmp_dir or em.get("TMPDIR") or tempfile.gettempdir()).strip()
    raw = str(min_free_mb) if min_free_mb is not None else em.get("AIMBA_TMP_MIN_FREE_MB", "").strip()
    min_mb = parse_positive_int(raw, name="AIMBA_TMP_MIN_FREE_MB") if raw else DEFAULT_TMP_MIN_FREE_MB
    try:
        free_b = int(getattr(disk_usage_fn(target), "free", 0))
    except OSError as exc:
        raise _fail(f"disk_usage failed for {target}: {exc}") from exc
    free_mb = free_b >> 20
    if free_b < (min_mb << 20):
        raise _fail(f"low space in {target}: {free_mb} MiB < {min_mb} MiB")
    return target, free_mb, min_mb

def _ensure_worker_q(url: str) -> str:
    p = _parse_http_url(url, "readyz URL")
    q = [(k, v) for k, v in _up.parse_qsl(p.query, keep_blank_values=True) if k != "require_worker"]
    q.append(("require_worker", "1"))
    return _up.urlunsplit((p.scheme, p.netloc, p.path, _up.urlencode(q), p.fragment))

def _is_readyz_ok(data: Any) -> tuple[bool, str]:
    if not isinstance(data, dict) or not data:
        return False, "empty or non-object JSON"
    pos = False
    for f in ("ready", "ok", "worker_ready"):
        if f in data:
            if data[f] is not True:
                return False, f"{f}={'false' if data[f] is False else repr(data[f])}"
            pos = True
    if "status" in data:
        st = data["status"].strip().lower() if isinstance(data["status"], str) else ""
        if st not in _HEALTHY:
            return False, f"status={st or repr(data['status'])}"
        pos = True
    return (True, "ok") if pos else (False, "no positive health signal")

def _open_readyz(url: str, timeout: float, opener: Callable[..., Any] | None) -> Any:
    if opener is not None:
        return opener(url, timeout=timeout)
    if (_up.urlsplit(url).hostname or "").lower() in _LOOPBACK:
        return _ur.build_opener(_ur.ProxyHandler({})).open(url, timeout=timeout)
    return _ur.urlopen(url, timeout=timeout)

def check_so_mcp_readyz(
    url: str, *, timeout_seconds: float = DEFAULT_READYZ_TIMEOUT_SECONDS, opener: Callable[..., Any] | None = None
) -> dict[str, Any]:
    if not math.isfinite(timeout_seconds) or timeout_seconds <= 0: raise _fail(f"invalid timeout_seconds={timeout_seconds}")
    t = _ensure_worker_q(url)
    try:
        with _open_readyz(t, timeout_seconds, opener) as r:
            code, body = int(getattr(r, "status", 200)), r.read(65536).decode("utf-8", "replace")
    except Exception as exc: raise _fail(f"/readyz unreachable ({t}): {exc}") from exc
    if code != 200: raise _fail(f"/readyz HTTP {code} ({t})")
    if not body.strip(): raise _fail(f"/readyz empty JSON ({t})")
    try: data = json.loads(body)
    except ValueError as exc: raise _fail(f"/readyz invalid JSON ({t}): {exc}") from exc
    ok, reason = _is_readyz_ok(data)
    if not ok: raise _fail(f"/readyz unhealthy ({reason}) at {t}")
    return data

def run_startup_preflight(
    env: Mapping[str, str], *, dry_run: bool = False, chatgpt_eval_cmd: str | None = None,
    verify_baseline_fn: Callable[..., int] | None = None,
    resolve_baseline_path_fn: Callable[[Mapping[str, str]], Path] | None = None,
    disk_usage_fn: Callable[[str], Any] = shutil.disk_usage,
    readyz_opener: Callable[..., Any] | None = None, required_vars: Sequence[str] = (),
) -> PreflightReport:
    checked = validate_required_env_vars(env, required_vars=required_vars)
    if dry_run:
        return PreflightReport("", 0, DEFAULT_TMP_MIN_FREE_MB, False, False, "", checked)
    td, free_mb, min_mb = check_tmp_free_space(env=env, disk_usage_fn=disk_usage_fn)
    base_ok = False
    if chatgpt_eval_cmd and verify_baseline_fn is not None:
        base_ok, ec = True, dict(env)
        rc = verify_baseline_fn(ec, require_expected_sha=False)
        if rc != 0:
            p = resolve_baseline_path_fn(ec) if resolve_baseline_path_fn else EXPECTED_BASELINE_DIGEST_PATH
            raise RuntimeError(f"Fail-Closed preflight: baseline_digest contract check failed (exit_code={rc}, path={p})")
    rurl = env.get("AIMBA_SO_MCP_READYZ_URL", "").strip()
    if rurl:
        rt_k = "AIMBA_SO_MCP_READYZ_TIMEOUT_SECONDS"
        rt_raw = env.get(rt_k, "").strip()
        t = parse_positive_float(rt_raw, name=rt_k) if rt_raw else DEFAULT_READYZ_TIMEOUT_SECONDS
        check_so_mcp_readyz(rurl, timeout_seconds=t, opener=readyz_opener)
    return PreflightReport(td, free_mb, min_mb, base_ok, bool(rurl), rurl, checked)

def release_flock_safely(fd: int) -> None:
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        pass

@contextlib.contextmanager
def managed_temp_workspace(
    *,
    prefix: str = "aimba-release-train-",
    base_dir: str | None = None,
    wal: Any = None,
) -> Iterator[str]:
    td = tempfile.mkdtemp(prefix=prefix, dir=base_dir)
    if wal is not None and hasattr(wal, "record_tmp_dir"):
        wal.record_tmp_dir(td)
    try:
        yield td
    finally:
        removed = False
        try:
            shutil.rmtree(td)
            removed = True
        except FileNotFoundError:
            removed = True
        except OSError as exc:
            print(f"WARNING: clean {td}: {exc}", file=sys.stderr)
        if wal is not None and removed:
            if hasattr(wal, "clear_tmp_dir"):
                wal.clear_tmp_dir()
            if hasattr(wal, "finalize_if_empty"):
                wal.finalize_if_empty()

def cleanup_stale_temp_dirs(
    base_dir: Path, *, prefixes: Sequence[str] = ("aimba-release-train-", "aimba-release-recover-"),
    max_age_seconds: float = DEFAULT_STALE_TMP_AGE_SECONDS, now: float | None = None,
) -> TempCleanupReport:
    if not base_dir.is_dir():
        return TempCleanupReport((), (), ())
    cur = time.time() if now is None else float(now)
    rem, skp, fail = [], [], []
    for e in sorted(base_dir.iterdir(), key=lambda p: p.name):
        if e.is_symlink() or not e.is_dir() or not any(e.name.startswith(p) for p in prefixes):
            continue
        try:
            if max(0.0, cur - e.stat().st_mtime) < max_age_seconds:
                skp.append(e.name); continue
            shutil.rmtree(e); rem.append(e.name)
        except OSError:
            fail.append(e.name)
    return TempCleanupReport(tuple(rem), tuple(skp), tuple(fail))

def _parse_staging_refs(raw: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for line in (raw or "").splitlines():
        p = line.strip().split()
        if len(p) >= 2 and _HEX_SHA_RE.match(p[0].lower()) and p[1].startswith(f"refs/heads/{STAGING_PREFIX}"):
            out.append((p[1].removeprefix("refs/heads/"), p[0].lower()))
    return out

def _is_staging_stale(br: str, active: set[str], today: date) -> bool:
    if not br.startswith(STAGING_PREFIX) or br in active:
        return False
    m = _STAGING_DATE_RE.match(br)
    if not m:
        return False
    try:
        return date.fromisoformat(m.group(1)) < today
    except ValueError:
        return False

def _prune_staging(gh: Any, repo_dir: str, pairs: Sequence[tuple[str, str]]) -> tuple[list[str], list[str]]:
    ok, fl = [], []
    for br, sha in pairs:
        try:
            gh._git_remote(["push", f"--force-with-lease=refs/heads/{br}:{sha}", "origin", "--", f":refs/heads/{br}"], cwd=repo_dir, timeout=30)
            ok.append(br)
        except Exception as exc:
            print(f"WARNING: prune {br}: {exc}", file=sys.stderr); fl.append(br)
    return ok, fl

def audit_and_clean_stale_staging_branches(
    gh: Any, *, repo_dir: str, active_staging_branches: Sequence[str] = (),
    delete_stale: bool = False, now: datetime | None = None,
) -> StagingHygieneReport:
    today = (now.astimezone(CST) if now is not None else datetime.now(CST)).date()
    active = {b.strip() for b in active_staging_branches if b and b.strip()}
    raw = gh._git_remote(["ls-remote", "--heads", "origin", f"refs/heads/{STAGING_PREFIX}*"], cwd=repo_dir)
    act, stale = [], []
    for br, sha in _parse_staging_refs(raw):
        (stale.append((br, sha)) if _is_staging_stale(br, active, today) else act.append(br))
    names = [b for b, _ in stale]
    if names:
        print(f"[release-train] WARNING: stale staging ({len(names)}): {', '.join(names)}", file=sys.stderr)
    deleted, failed = _prune_staging(gh, repo_dir, stale) if delete_stale else ([], [])
    return StagingHygieneReport(tuple(sorted(act)), tuple(sorted(names)), tuple(sorted(deleted)), tuple(sorted(failed)))

def _check_json_cfg(path: Path) -> None:
    if not path.is_file():
        raise PreflightContractError(f"CI contract: missing {path}")
    try:
        data = json.loads(path.read_text("utf-8"))
    except Exception as exc:
        raise PreflightContractError(f"CI contract: bad JSON {path}: {exc}") from exc
    if not isinstance(data, dict) or not data:
        raise PreflightContractError(f"CI contract: empty JSON {path}")

def _load_ci(n: str) -> Any: return sys.modules.get(f"scripts.ci.{n}") or sys.modules.get(n) or importlib.import_module(n)

def run_ci_contract_check(repo_root: Path | None = None) -> dict[str, Any]:
    root = repo_root or Path(__file__).resolve().parents[2]
    disp, rt, rte, rtl, rts = (_load_ci(m) for m in ("chatgpt_eval_dispatch", "release_train", "release_train_evidence", "release_train_locking", "release_train_selection"))
    for a, e, l in (
        (disp.DEFAULT_BASELINE_DIGEST_PATH, EXPECTED_BASELINE_DIGEST_PATH, "DEFAULT_BASELINE_DIGEST_PATH"),
        (str(rt._resolve_baseline_digest_path({})), EXPECTED_BASELINE_DIGEST_PATH, "baseline_digest"),
        (rtl.DEFAULT_LOCK_FILE, EXPECTED_LOCK_FILE, "DEFAULT_LOCK_FILE"),
        (rte.DEFAULT_SESSION_DB, EXPECTED_SESSION_DB, "DEFAULT_SESSION_DB"),
    ):
        if a != e: raise PreflightContractError(f"CI contract: {l}={a!r} != {e!r}")
    for name in ("main-required-contexts.json", "release-owners.json"):
        _check_json_cfg(root / "scripts" / "ci" / "config" / name)
    req = list(rts.load_required_checks(root))
    if not req:
        raise PreflightContractError("CI contract: empty required checks")
    for attr in ("_verify_baseline_digest", "_resolve_baseline_digest_path", "run_startup_preflight"):
        if not hasattr(rt, attr):
            raise PreflightContractError(f"CI contract: missing {attr!r}")
    return {"ok": True, "baseline_digest_path": disp.DEFAULT_BASELINE_DIGEST_PATH, "lock_file": rtl.DEFAULT_LOCK_FILE, "session_db": rte.DEFAULT_SESSION_DB, "required_checks_count": len(req)}

def main(argv: Sequence[str] | None = None) -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--ci-contract-check", action="store_true")
    p.add_argument("--repo-root", default=None)
    args = p.parse_args(argv)
    if not args.ci_contract_check:
        p.error("specify --ci-contract-check")
    try:
        out = run_ci_contract_check(Path(args.repo_root) if args.repo_root else None)
    except PreflightContractError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 1
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Opt-in self-service PR preflight CLI reusing exact release-train prompt builders & receipts.

Strictly opt-in for developer/agent self-checks before opening or merging a PR.
NOT a mandatory CI gate. Reuses `build_pr_review_prompt`, `build_owner_review_prompt`,
`compute_owner_domain_scope_fingerprint`, `prompt_core_spec_sha256`, `parse_owner_approval`,
`prompt_requires_eleven_questions`, and the immutable SQLite receipts ledger directly so
preflight prompts and Stage 1 Owner B-K receipts never drift from the production release train.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

try:
    from scripts.ci.release_approval import (
        DEFAULT_CONFIG_PATH,
        _DISPATCH_SESSION_RE,
        build_owner_review_prompt,
        build_pr_review_prompt,
        find_orphan_paths,
        load_release_owners,
        parse_owner_approval,
        resolve_impacted_owners,
    )
    from scripts.ci.release_train_drift_gate import (
        compute_owner_domain_scope_fingerprint,
        normalize_repo_id,
    )
    from scripts.ci.release_train_eleven_questions import prompt_requires_eleven_questions
    from scripts.ci.release_train_evidence import DEFAULT_SESSION_DB
    from scripts.ci.release_train_gemini_receipts import (
        ARCHIVES_DIR_NAME,
        _init_receipts_db,
        _now_iso,
        _write_immutable_archive,
        receipts_db_path_for,
    )
    from scripts.ci.release_train_owner_state import (
        _extract_target_repo,
        prompt_core_spec_sha256,
    )
except ImportError:
    _ci_dir = str(Path(__file__).resolve().parent)
    if _ci_dir not in sys.path:
        sys.path.insert(0, _ci_dir)
    from release_approval import (  # type: ignore[no-redef]
        DEFAULT_CONFIG_PATH,
        _DISPATCH_SESSION_RE,
        build_owner_review_prompt,
        build_pr_review_prompt,
        find_orphan_paths,
        load_release_owners,
        parse_owner_approval,
        resolve_impacted_owners,
    )
    from release_train_drift_gate import (  # type: ignore[no-redef]
        compute_owner_domain_scope_fingerprint,
        normalize_repo_id,
    )
    from release_train_eleven_questions import (  # type: ignore[no-redef]
        prompt_requires_eleven_questions,
    )
    from release_train_evidence import DEFAULT_SESSION_DB  # type: ignore[no-redef]
    from release_train_gemini_receipts import (  # type: ignore[no-redef]
        ARCHIVES_DIR_NAME,
        _init_receipts_db,
        _now_iso,
        _write_immutable_archive,
        receipts_db_path_for,
    )
    from release_train_owner_state import (  # type: ignore[no-redef]
        _extract_target_repo,
        prompt_core_spec_sha256,
    )

_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)


def _git_changed_files(repo_root: Path, base_sha: str, head_sha: str) -> list[str]:
    proc = subprocess.run(
        ["git", "-c", "core.quotePath=false", "diff", "--name-only", "--no-renames", "-z", f"{base_sha}..{head_sha}"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=True,
    )
    return [p for p in proc.stdout.split("\x00") if p]


def _git_diff_stat(repo_root: Path, base_sha: str, head_sha: str) -> str:
    proc = subprocess.run(
        ["git", "-c", "core.quotePath=false", "diff", "--stat", f"{base_sha}..{head_sha}"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _resolve_default_session_db() -> str:
    return (
        os.environ.get("AIMBA_PREFLIGHT_SESSION_DB")
        or os.environ.get("AIMBA_SESSION_DB")
        or DEFAULT_SESSION_DB
    )


def _ensure_session_db_anchor(session_db: Path) -> None:
    """Ensure an explicit custom session_db anchor exists without ever mutating an existing DB."""
    if session_db.exists():
        return
    session_db.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(session_db), flags, 0o600)
        os.close(fd)
    except FileExistsError:
        pass


def persist_preflight_owner_receipt(
    *,
    session_db: Path,
    session_id: str,
    prompt: str,
    reply: str,
    repo: str | None = None,
    provider: str = "gemini",
    model: str = "preflight",
    mode: str = "preflight",
    bridge_url: str = "preflight-cli://local",
    bridge_chat_id: str = "",
    created_at: str | None = None,
) -> dict[str, Any]:
    """Persist a validated Stage 1 Owner APPROVE receipt using the exact release-train SQLite schema."""
    sid = (session_id or "").strip()
    if not _UUID_RE.fullmatch(sid):
        raise ValueError(f"Invalid verified_conversation_id UUID: {session_id!r}")
    if not prompt or not reply:
        raise ValueError("Both prompt and reply must be non-empty to persist a receipt")
    if repo is not None:
        norm_repo = normalize_repo_id(repo)
        if norm_repo is None:
            raise ValueError(f"Invalid repository identifier: {repo!r}")
        prompt_repo, prompt_repo_ok = _extract_target_repo(prompt)
        if not prompt_repo_ok or prompt_repo != norm_repo:
            raise ValueError(
                f"Prompt Target Repository {prompt_repo!r} does not match repo {norm_repo!r} (Fail-Closed)"
            )

    _ensure_session_db_anchor(session_db)
    r_db = receipts_db_path_for(session_db)
    archives_dir = r_db.parent / ARCHIVES_DIR_NAME
    prompt_sha = hashlib.sha256(prompt.encode("utf-8")).hexdigest()
    reply_sha = hashlib.sha256(reply.encode("utf-8")).hexdigest()
    ts = created_at or _now_iso()

    con: sqlite3.Connection | None = None
    archive_path: str | None = None
    try:
        con = _init_receipts_db(r_db)
        existing = con.execute(
            "SELECT prompt_sha256, reply_sha256, archive_path, archive_sha256 "
            "FROM gemini_owner_receipts WHERE session_id=?",
            (sid,),
        ).fetchone()
        if existing is not None:
            ex_psha, ex_rsha, ex_apath, ex_asha = existing
            if ex_psha == prompt_sha and ex_rsha == reply_sha and ex_asha == reply_sha:
                return {
                    "persisted": True,
                    "status": "already_persisted",
                    "session_id": sid,
                    "receipt_db": str(r_db),
                    "archive_path": str(ex_apath),
                    "prompt_sha256": prompt_sha,
                    "reply_sha256": reply_sha,
                }
            raise RuntimeError(
                f"Conflicting receipt already exists for session_id={sid} (Fail-Closed)"
            )

        archive_path, arch_sha, arch_size = _write_immutable_archive(archives_dir, sid, reply)
        con.execute(
            """INSERT INTO gemini_owner_receipts
               (session_id,prompt_text,prompt_sha256,reply_sha256,archive_path,archive_sha256,archive_size,
                provider,model,mode,bridge_url,bridge_chat_id,created_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                sid,
                prompt,
                prompt_sha,
                arch_sha,
                archive_path,
                arch_sha,
                arch_size,
                provider,
                model,
                mode,
                bridge_url,
                bridge_chat_id,
                ts,
            ),
        )
        con.commit()
    except Exception:
        if archive_path is not None:
            try:
                os.unlink(archive_path)
            except OSError:
                pass
        raise
    finally:
        if con is not None:
            con.close()

    return {
        "persisted": True,
        "status": "written",
        "session_id": sid,
        "receipt_db": str(r_db),
        "archive_path": archive_path,
        "prompt_sha256": prompt_sha,
        "reply_sha256": reply_sha,
    }


def build_preflight_plan(
    *,
    repo: str,
    repo_root: Path,
    pr_number: int,
    base_sha: str,
    head_sha: str,
    changed_files: Sequence[str],
    pr_title: str = "",
    release_branch: str = "release/preflight",
    diff_summary: str = "",
    layer: str = "both",
    config: Mapping[str, Any] | None = None,
    strict_orphans: bool = True,
    trusted_ref: str | None = None,
) -> dict[str, Any]:
    """Build exact Layer 1 and/or Layer 2 slim prompts aligned 100% with release-train reuse."""
    cfg = dict(config) if config is not None else load_release_owners(DEFAULT_CONFIG_PATH)
    norm_repo = normalize_repo_id(repo)
    if norm_repo is None:
        raise ValueError(f"Invalid repository identifier: {repo!r}")
    files = list(changed_files)
    norm_base = base_sha.strip().lower()
    norm_head = head_sha.strip().lower()
    effective_trusted_ref = (
        trusted_ref.strip() if (trusted_ref and trusted_ref.strip()) else norm_base
    )
    orphans = find_orphan_paths(files, cfg)
    impacted_owners, chief_owner = resolve_impacted_owners(files, cfg)
    chief_upper = str(chief_owner or "A").strip().upper()
    orphan_fallback_owner = chief_upper if (orphans and not strict_orphans) else None
    owners_map = cfg.get("owners") or {}

    prompts: dict[str, dict[str, Any]] = {}
    if layer in ("1", "both"):
        l1 = build_pr_review_prompt(
            repo=repo,
            pr_number=pr_number,
            base_sha=norm_base,
            head_sha=norm_head,
            changed_files=files,
            pr_title=pr_title,
            impacted_owners=impacted_owners,
        )
        prompts["layer1"] = {
            "prompt": l1,
            "sha256": hashlib.sha256(l1.encode("utf-8")).hexdigest(),
            "bytes": len(l1.encode("utf-8")),
        }

    owner_ids_for_plan: list[str] = list(impacted_owners) if layer in ("2", "both") else []
    if orphan_fallback_owner and orphan_fallback_owner not in owner_ids_for_plan:
        owner_ids_for_plan.append(orphan_fallback_owner)

    if owner_ids_for_plan:
        for oid in owner_ids_for_plan:
            oid_upper = str(oid).strip().upper()
            spec = owners_map.get(oid, {})
            is_chief = (oid_upper == chief_upper) or bool(spec.get("is_chief_owner"))
            is_orphan_fallback = orphan_fallback_owner is not None and oid_upper == orphan_fallback_owner
            scope_fp = (
                None
                if is_chief
                else compute_owner_domain_scope_fingerprint(
                    repo_root,
                    oid_upper,
                    cfg,
                    base_sha=norm_base,
                    release_sha=norm_head,
                    changed_files=files,
                    repo=norm_repo,
                )
            )
            l2 = build_owner_review_prompt(
                repo_root,
                oid_upper,
                cfg,
                release_branch=release_branch,
                release_sha=norm_head,
                pr_numbers=(pr_number,),
                changed_files=files,
                diff_summary=diff_summary,
                trusted_ref=effective_trusted_ref,
                impacted_owners=impacted_owners,
                domain_scoped=not is_chief,
                base_sha=norm_base,
                slim_prompt=True,
                domain_scope_fingerprint=scope_fp,
                repo=norm_repo,
            )
            core_sha = None if is_chief else prompt_core_spec_sha256(l2, release_sha=norm_head)
            prompts[f"owner_{oid_upper}"] = {
                "owner": oid_upper,
                "is_chief_owner": is_chief,
                "orphan_fallback": is_orphan_fallback,
                "prompt": l2,
                "sha256": hashlib.sha256(l2.encode("utf-8")).hexdigest(),
                "prompt_core_spec_sha256": core_sha,
                "domain_scope_fingerprint": scope_fp,
                "domain_scoped": not is_chief,
                "trusted_ref": effective_trusted_ref,
                "bytes": len(l2.encode("utf-8")),
            }

    return {
        "opt_in": True,
        "repo": repo,
        "repo_normalized": norm_repo,
        "pr_number": pr_number,
        "base_sha": norm_base,
        "head_sha": norm_head,
        "trusted_ref": effective_trusted_ref,
        "changed_files_count": len(files),
        "impacted_owners": impacted_owners,
        "chief_owner": chief_upper,
        "orphan_paths": orphans,
        "orphan_fallback_owner": orphan_fallback_owner,
        "orphan_check_passed": (len(orphans) == 0) if strict_orphans else True,
        "prompts": prompts,
    }


def _validate_and_persist_owner_dispatch(
    *,
    entry: Mapping[str, Any],
    prompt_text: str,
    head_sha: str,
    chief_owner: str,
    repo: str | None = None,
    returncode: int,
    stdout: str,
    session_id: str | None,
    session_db: Path | None,
    persist_receipts: bool,
) -> dict[str, Any]:
    """Validate an Owner dispatch via parse_owner_approval + 11Q (Fail-Closed) and persist APPROVE."""
    oid = str(entry["owner"]).strip().upper()
    is_chief = bool(entry.get("is_chief_owner")) or oid == chief_owner
    if returncode != 0:
        return {
            "validation_ok": False,
            "validation_reason": f"Owner {oid}: eval_cmd exited with status {returncode}",
            "receipt_persisted": False,
            "receipt_status": "skipped_nonzero_exit",
        }
    if not session_id:
        return {
            "validation_ok": False,
            "validation_reason": f"Owner {oid}: missing verified_conversation_id on stderr (Fail-Closed)",
            "receipt_persisted": False,
            "receipt_status": "skipped_missing_session_id",
        }
    parsed, reason = parse_owner_approval(
        stdout,
        expected_owner=oid,
        expected_sha=head_sha,
        expected_session_id=session_id,
        require_expected_session_id=True,
        require_eleven_questions=prompt_requires_eleven_questions(prompt_text),
    )
    if parsed is None:
        return {
            "validation_ok": False,
            "validation_reason": reason,
            "receipt_persisted": False,
            "receipt_status": "skipped_validation_failed",
        }
    out: dict[str, Any] = {
        "validation_ok": True,
        "validation_reason": reason,
        "verdict": parsed.verdict,
        "summary": parsed.summary,
        "receipt_persisted": False,
    }
    if parsed.verdict != "APPROVE":
        out["receipt_status"] = "skipped_non_approve"
        return out
    if is_chief:
        out["receipt_status"] = "skipped_chief_owner"
        return out
    if not persist_receipts or session_db is None:
        out["receipt_status"] = "skipped_disabled"
        return out

    rec = persist_preflight_owner_receipt(
        session_db=session_db,
        session_id=session_id,
        prompt=prompt_text,
        reply=stdout,
        repo=repo,
    )
    out.update(
        {
            "receipt_persisted": True,
            "receipt_status": rec["status"],
            "receipt_db": rec["receipt_db"],
            "archive_path": rec["archive_path"],
        }
    )
    return out


def dispatch_preflight_prompts(
    plan: Mapping[str, Any],
    *,
    eval_cmd: str,
    timeout_seconds: int = 900,
    session_db: Path | str | None = None,
    persist_receipts: bool = True,
) -> dict[str, dict[str, Any]]:
    """Optional live dispatch of preflight prompts via an external eval command (e.g. so-mcp)."""
    argv = shlex.split(eval_cmd)
    if not argv:
        raise ValueError("eval_cmd must be non-empty")
    head_sha = str(plan.get("head_sha") or "").strip().lower()
    chief_owner = str(plan.get("chief_owner") or "A").strip().upper()
    plan_repo = plan.get("repo_normalized") or plan.get("repo")
    db_path = Path(session_db) if (session_db is not None and str(session_db).strip()) else None

    outputs: dict[str, dict[str, Any]] = {}
    for key, entry in (plan.get("prompts") or {}).items():
        prompt_text = str(entry["prompt"])
        proc = subprocess.run(
            argv,
            input=prompt_text,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
        m_sid = _DISPATCH_SESSION_RE.search(proc.stderr or "")
        sid = m_sid.group(1) if m_sid else None
        result: dict[str, Any] = {
            "returncode": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr[:2000],
            "verified_conversation_id": sid,
            "receipt_persisted": False,
        }
        if "owner" in entry:
            result.update(
                _validate_and_persist_owner_dispatch(
                    entry=entry,
                    prompt_text=prompt_text,
                    head_sha=head_sha,
                    chief_owner=chief_owner,
                    repo=str(plan_repo) if plan_repo else None,
                    returncode=proc.returncode,
                    stdout=proc.stdout,
                    session_id=sid,
                    session_db=db_path,
                    persist_receipts=persist_receipts,
                )
            )
        outputs[key] = result
    return outputs


def _dispatch_succeeded(dispatch_results: Mapping[str, Mapping[str, Any]]) -> bool:
    if not dispatch_results:
        return False
    for entry in dispatch_results.values():
        if entry.get("returncode") != 0:
            return False
        if "validation_ok" in entry and (
            not entry.get("validation_ok") or entry.get("verdict") != "APPROVE"
        ):
            return False
    return True


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Opt-in self-service PR preflight CLI (reuses exact release-train prompt builders & receipts)."
    )
    parser.add_argument("--repo", default="oahcom/AiMemoryBrainArchitecture")
    parser.add_argument("--repo-root", default=str(Path(__file__).resolve().parents[2]))
    parser.add_argument("--pr", type=int, required=True, help="PR number")
    parser.add_argument("--base", required=True, help="Base commit SHA")
    parser.add_argument("--head", required=True, help="Head commit SHA")
    parser.add_argument("--title", default="", help="Optional PR title")
    parser.add_argument("--changed-file", action="append", default=[], help="Explicit changed file (repeatable)")
    parser.add_argument("--layer", choices=("1", "2", "both"), default="both")
    parser.add_argument("--config", default=str(DEFAULT_CONFIG_PATH))
    parser.add_argument("--trusted-ref", default=None, help="Trusted Git ref for baseline prompts (default: --base)")
    parser.add_argument("--allow-orphan-paths", action="store_true")
    parser.add_argument("--dispatch", action="store_true", help="Dispatch prompts via --eval-cmd")
    parser.add_argument("--eval-cmd", default="", help="Stateless command reading prompt on stdin")
    parser.add_argument(
        "--session-db",
        default=_resolve_default_session_db(),
        help="Path to so-mcp SQLite DB anchoring the private receipts ledger (pass an isolated path for dry runs)",
    )
    parser.add_argument(
        "--no-persist-receipts",
        action="store_true",
        help="Do not write validated Stage 1 Owner APPROVE receipts to SQLite",
    )
    parser.add_argument("--include-prompts", action="store_true", help="Include full prompt text in JSON output")
    args = parser.parse_args(argv)

    repo_root = Path(args.repo_root).resolve()
    changed_files = list(args.changed_file) if args.changed_file else _git_changed_files(repo_root, args.base, args.head)
    diff_summary = "" if args.changed_file else _git_diff_stat(repo_root, args.base, args.head)
    cfg = load_release_owners(Path(args.config))

    plan = build_preflight_plan(
        repo=args.repo,
        repo_root=repo_root,
        pr_number=args.pr,
        base_sha=args.base,
        head_sha=args.head,
        changed_files=changed_files,
        pr_title=args.title,
        diff_summary=diff_summary,
        layer=args.layer,
        config=cfg,
        strict_orphans=not args.allow_orphan_paths,
        trusted_ref=args.trusted_ref,
    )

    dispatch_ok = True
    if args.dispatch:
        if not args.eval_cmd.strip():
            print("ERROR: --eval-cmd is required with --dispatch", file=sys.stderr)
            return 2
        plan["dispatch_results"] = dispatch_preflight_prompts(
            plan,
            eval_cmd=args.eval_cmd,
            session_db=args.session_db,
            persist_receipts=not args.no_persist_receipts,
        )
        dispatch_ok = _dispatch_succeeded(plan["dispatch_results"])

    if not args.include_prompts:
        for entry in plan["prompts"].values():
            entry.pop("prompt", None)

    print(json.dumps(plan, ensure_ascii=False, indent=2))
    return 0 if (plan["orphan_check_passed"] and dispatch_ok) else 1


if __name__ == "__main__":
    raise SystemExit(main())

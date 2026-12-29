#!/usr/bin/env python3
"""Generate a deterministic, multi-repo baseline_digest.json compatible with control-plane verification."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from datetime import date
from pathlib import Path
from typing import Any

MAX_DIGEST_BYTES = 4096
WARN_DIGEST_BYTES = 2048
FORMAT_VERSION = 2
DEFAULT_REQUIRED_CONTEXTS_PATH = Path("scripts/ci/config/main-required-contexts.json")
DEFAULT_ALLOWLIST_PATH = Path("scripts/ci/config/base-health-allowlist.yaml")
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_SAFE_GIT_FLAGS = ("-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "core.pager=cat")


def _run_git(repo_root: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", *_SAFE_GIT_FLAGS, "-C", str(repo_root), *args],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="strict",
        timeout=15,
    )
    return result.stdout.strip()


def _validate_nonempty_str_list(raw: Any, field: str) -> list[str]:
    if not isinstance(raw, list) or not raw:
        raise ValueError(f"{field} must be a non-empty list of strings.")
    items: list[str] = []
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"{field} entries must be non-empty strings.")
        items.append(item.strip())
    return items


def load_required_contexts(path: Path) -> list[str]:
    """Read active required CI contexts from either an inventory JSON or plain JSON string list."""
    document = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(document, list):
        return _validate_nonempty_str_list(document, "required_contexts")
    if not isinstance(document, dict):
        raise ValueError("Required contexts file must be a JSON object or list.")
    if "required_contexts" in document:
        return _validate_nonempty_str_list(document["required_contexts"], "required_contexts")
    inventories = document.get("inventories")
    if not isinstance(inventories, list):
        raise ValueError("Required contexts JSON must contain 'required_contexts' or 'inventories'.")
    active = [inv for inv in inventories if isinstance(inv, dict) and inv.get("effective_until") is None]
    if not active:
        raise ValueError("No active required-context inventory found.")
    return _validate_nonempty_str_list(active[-1].get("contexts"), "active inventory contexts")


def load_architecture_red_lines(path: Path) -> list[str]:
    """Read non-empty architecture red lines from JSON list/object or line-delimited text."""
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        data = json.loads(text)
        if isinstance(data, dict):
            return _validate_nonempty_str_list(data.get("architecture_red_lines"), "architecture_red_lines")
        return _validate_nonempty_str_list(data, "architecture_red_lines")
    lines = [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]
    return _validate_nonempty_str_list(lines, "architecture_red_lines")


def _parse_allowlist_entry(entry: Any) -> dict[str, str]:
    if not isinstance(entry, dict):
        raise ValueError("Every allowlist entry must be a mapping.")
    context, work_item_id, expires_on = entry.get("context"), entry.get("work_item_id"), entry.get("expires_on")
    if not all(isinstance(v, str) and v.strip() for v in (context, work_item_id, expires_on)):
        raise ValueError("Allowlist entries require non-empty string context, work_item_id and expires_on.")
    clean_exp = expires_on.strip()
    try:
        parsed = date.fromisoformat(clean_exp)
    except ValueError as exc:
        raise ValueError("Allowlist expires_on must be a valid ISO YYYY-MM-DD date.") from exc
    if len(clean_exp) != 10 or parsed.isoformat() != clean_exp:
        raise ValueError("Allowlist expires_on must use canonical YYYY-MM-DD format.")
    return {"context": context.strip(), "work_item_id": work_item_id.strip(), "expires_on": clean_exp}


def load_active_allowlist(path: Path) -> list[dict[str, str]]:
    """Read optional YAML allowlist entries without copying long rationale fields."""
    if not path.is_file():
        return []
    try:
        import yaml
    except ImportError as exc:
        raise RuntimeError("PyYAML is required to parse YAML allowlist files.") from exc
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    if document is None:
        return []
    if not isinstance(document, dict):
        raise ValueError("Allowlist YAML must contain a mapping.")
    entries = document.get("entries", [])
    if not isinstance(entries, list):
        raise ValueError("Allowlist entries must be a list.")
    return [_parse_allowlist_entry(entry) for entry in entries]


def _normalize_repo(repo: str) -> str:
    clean = str(repo or "").strip().lower()
    if not _REPO_RE.fullmatch(clean):
        raise ValueError(f"Invalid repository identifier: {repo!r}")
    owner, name = clean.split("/", 1)
    if owner in {".", ".."} or name in {".", ".."}:
        raise ValueError(f"Invalid repository identifier: {repo!r}")
    return clean


def generate_digest(
    repo_root: Path,
    *,
    repo: str,
    required_contexts_path: Path | None = None,
    red_lines_path: Path | None = None,
    red_lines: list[str] | None = None,
    allowlist_path: Path | None = None,
    release_mode: str = "single_pr_squash",
    default_branch: str = "main",
) -> bytes:
    """Generate deterministic UTF-8 LF JSON matching control-plane verify_repo_baseline_digest_json."""
    root = repo_root.resolve()
    if not root.is_dir():
        raise NotADirectoryError(str(root))
    norm_repo = _normalize_repo(repo)
    head_sha = _run_git(root, "rev-parse", "HEAD").lower()
    if not _HEX40_RE.fullmatch(head_sha):
        raise ValueError(f"Invalid HEAD commit SHA: {head_sha!r}")

    ctx_raw = str(required_contexts_path) if required_contexts_path is not None else str(DEFAULT_REQUIRED_CONTEXTS_PATH)
    ctx_path = _resolve_repo_relative(root, ctx_raw)
    assert ctx_path is not None
    contexts = load_required_contexts(ctx_path)
    if red_lines is not None:
        eff_red_lines = _validate_nonempty_str_list(red_lines, "architecture_red_lines")
    elif red_lines_path is not None:
        eff_rl_path = _resolve_repo_relative(root, str(red_lines_path))
        assert eff_rl_path is not None
        eff_red_lines = load_architecture_red_lines(eff_rl_path)
    else:
        raise ValueError("Either red_lines or red_lines_path must be provided.")

    if allowlist_path is not None:
        eff_allowlist_path = _resolve_repo_relative(root, str(allowlist_path))
        assert eff_allowlist_path is not None
        exemptions = load_active_allowlist(eff_allowlist_path)
    else:
        default_al_raw = root / DEFAULT_ALLOWLIST_PATH
        if default_al_raw.exists() or default_al_raw.is_symlink():
            eff_allowlist_path = _resolve_repo_relative(root, str(DEFAULT_ALLOWLIST_PATH))
            assert eff_allowlist_path is not None
            exemptions = load_active_allowlist(eff_allowlist_path)
        else:
            exemptions = []

    document: dict[str, Any] = {
        "format_version": FORMAT_VERSION,
        "repo": norm_repo,
        "head_sha": head_sha,
        "default_branch": default_branch.strip() or "main",
        "release_mode": release_mode.strip() or "single_pr_squash",
        "required_contexts": contexts,
        "architecture_red_lines": eff_red_lines,
        "allowlist_entries": {"count": len(exemptions), "entries": exemptions},
    }
    output = (json.dumps(document, ensure_ascii=False, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")
    if len(output) > MAX_DIGEST_BYTES:
        raise ValueError(f"Baseline digest exceeds {MAX_DIGEST_BYTES} bytes: {len(output)} bytes.")
    if b"\r" in output or not output.endswith(b"\n"):
        raise ValueError("Generated digest must be LF-only UTF-8.")
    output.decode("utf-8", errors="strict")
    return output


def compute_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_lf_file(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as stream:
        stream.write(data)


def _resolve_repo_relative(repo_root: Path, raw: str | None) -> Path | None:
    if not raw:
        return None
    root_resolved = repo_root.resolve()
    p = Path(raw)
    if p.is_absolute():
        candidate = p.resolve()
    else:
        candidate = (root_resolved / p).resolve()
    try:
        candidate.relative_to(root_resolved)
    except ValueError as exc:
        raise ValueError(f"Path escapes repository root: {raw!r}") from exc
    return candidate


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate a deterministic multi-repo baseline_digest.json.")
    parser.add_argument("--repo", required=True, help="Repository full name (owner/repo).")
    parser.add_argument("--repo-root", type=Path, default=Path.cwd(), help="Target repository checkout root.")
    parser.add_argument("--required-contexts-file", default=None, help="Path to required contexts JSON file.")
    parser.add_argument("--red-lines-file", default=None, help="Path to architecture red lines JSON or text file.")
    parser.add_argument("--red-line", action="append", default=None, help="Architecture red line item (repeatable).")
    parser.add_argument("--allowlist-file", default=None, help="Optional YAML allowlist file.")
    parser.add_argument("--release-mode", default="single_pr_squash", choices=("daily_batch_ff", "single_pr_squash"))
    parser.add_argument("--default-branch", default="main")
    parser.add_argument("--output", type=Path, default=None, help="Write digest JSON bytes to this path.")
    parser.add_argument("--sha256-out", type=Path, default=None, help="Write lowercase SHA-256 + LF to this path.")
    args = parser.parse_args(argv)
    try:
        digest = generate_digest(
            args.repo_root,
            repo=args.repo,
            required_contexts_path=_resolve_repo_relative(args.repo_root, args.required_contexts_file),
            red_lines_path=_resolve_repo_relative(args.repo_root, args.red_lines_file),
            red_lines=args.red_line,
            allowlist_path=_resolve_repo_relative(args.repo_root, args.allowlist_file),
            release_mode=args.release_mode,
            default_branch=args.default_branch,
        )
        digest_sha256 = compute_sha256(digest)
        if len(digest) >= WARN_DIGEST_BYTES:
            print(f"warning: baseline digest is {len(digest)} bytes (warn={WARN_DIGEST_BYTES}).", file=sys.stderr)
        if args.output is not None:
            write_lf_file(args.output, digest)
        else:
            sys.stdout.buffer.write(digest)
        if args.sha256_out is not None:
            write_lf_file(args.sha256_out, (digest_sha256 + "\n").encode("ascii"))
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        print(f"baseline digest generation failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

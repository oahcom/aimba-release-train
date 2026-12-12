#!/usr/bin/env python3
"""Opt-in self-service PR preflight CLI reusing exact release-train prompt builders.

Strictly opt-in for developer/agent self-checks before opening or merging a PR.
NOT a mandatory CI gate. Reuses `build_pr_review_prompt`, `build_owner_review_prompt`,
`map_changed_paths_to_owners`, and `find_orphan_paths` directly so preflight prompts
never drift from the production release train.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

try:
    from scripts.ci.release_approval import (
        DEFAULT_CONFIG_PATH,
        build_owner_review_prompt,
        build_pr_review_prompt,
        find_orphan_paths,
        load_release_owners,
        resolve_impacted_owners,
    )
except ImportError:
    _ci_dir = str(Path(__file__).resolve().parent)
    if _ci_dir not in sys.path:
        sys.path.insert(0, _ci_dir)
    from release_approval import (  # type: ignore[no-redef]
        DEFAULT_CONFIG_PATH,
        build_owner_review_prompt,
        build_pr_review_prompt,
        find_orphan_paths,
        load_release_owners,
        resolve_impacted_owners,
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
        ["git", "diff", "--stat", f"{base_sha}..{head_sha}"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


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
) -> dict[str, Any]:
    """Build exact Layer 1 and/or Layer 2 slim prompts plus owner/orphan diagnostics."""
    cfg = dict(config) if config is not None else load_release_owners(DEFAULT_CONFIG_PATH)
    files = list(changed_files)
    orphans = find_orphan_paths(files, cfg)
    impacted_owners, chief_owner = resolve_impacted_owners(files, cfg)

    prompts: dict[str, dict[str, Any]] = {}
    if layer in ("1", "both"):
        l1 = build_pr_review_prompt(
            repo=repo,
            pr_number=pr_number,
            base_sha=base_sha,
            head_sha=head_sha,
            changed_files=files,
            pr_title=pr_title,
            impacted_owners=impacted_owners,
        )
        prompts["layer1"] = {
            "prompt": l1,
            "sha256": hashlib.sha256(l1.encode("utf-8")).hexdigest(),
            "bytes": len(l1.encode("utf-8")),
        }

    if layer in ("2", "both"):
        for oid in impacted_owners:
            l2 = build_owner_review_prompt(
                repo_root,
                oid,
                cfg,
                release_branch=release_branch,
                release_sha=head_sha,
                pr_numbers=(pr_number,),
                changed_files=files,
                diff_summary=diff_summary,
                impacted_owners=impacted_owners,
                base_sha=base_sha,
                slim_prompt=True,
            )
            prompts[f"owner_{oid}"] = {
                "owner": oid,
                "prompt": l2,
                "sha256": hashlib.sha256(l2.encode("utf-8")).hexdigest(),
                "bytes": len(l2.encode("utf-8")),
            }

    return {
        "opt_in": True,
        "repo": repo,
        "pr_number": pr_number,
        "base_sha": base_sha,
        "head_sha": head_sha,
        "changed_files_count": len(files),
        "impacted_owners": impacted_owners,
        "chief_owner": chief_owner,
        "orphan_paths": orphans,
        "orphan_check_passed": (len(orphans) == 0) if strict_orphans else True,
        "prompts": prompts,
    }


def dispatch_preflight_prompts(
    plan: Mapping[str, Any],
    *,
    eval_cmd: str,
    timeout_seconds: int = 900,
) -> dict[str, dict[str, Any]]:
    """Optional live dispatch of preflight prompts via an external eval command (e.g. so-mcp)."""
    argv = shlex.split(eval_cmd)
    if not argv:
        raise ValueError("eval_cmd must be non-empty")
    outputs: dict[str, dict[str, Any]] = {}
    for key, entry in (plan.get("prompts") or {}).items():
        proc = subprocess.run(
            argv,
            input=str(entry["prompt"]),
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
        outputs[key] = {
            "returncode": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr[:2000],
        }
    return outputs


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Opt-in self-service PR preflight CLI (reuses exact release-train prompt builders)."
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
    parser.add_argument("--allow-orphan-paths", action="store_true")
    parser.add_argument("--dispatch", action="store_true", help="Dispatch prompts via --eval-cmd")
    parser.add_argument("--eval-cmd", default="", help="Stateless command reading prompt on stdin")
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
    )

    if args.dispatch:
        if not args.eval_cmd.strip():
            print("ERROR: --eval-cmd is required with --dispatch", file=sys.stderr)
            return 2
        plan["dispatch_results"] = dispatch_preflight_prompts(plan, eval_cmd=args.eval_cmd)

    if not args.include_prompts:
        for entry in plan["prompts"].values():
            entry.pop("prompt", None)

    print(json.dumps(plan, ensure_ascii=False, indent=2))
    return 0 if plan["orphan_check_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

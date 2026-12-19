#!/usr/bin/env python3
"""CI File-Overlap Consolidation Gate for release/YYYY-MM-DD pull requests.

Enforces explicit disposition labels, supersedes commit trailers, and non-empty
overlap reasons when a PR targeting a release branch modifies files also touched
by unpromoted commits in ``main..release/YYYY-MM-DD``.

Exit codes:
  0 - Pass (non-release base, no overlap without stray labels, or valid disposition)
  1 - Fail (overlap violation, stale label, hold label, shallow/missing refs, or error)
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

sys.modules.setdefault("check_pr_file_overlap", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.check_pr_file_overlap", sys.modules[__name__])

try:
    from scripts.ci._release_train_issue_bundle import _strip_markdown_code
    from scripts.ci.owner_gate_state import RELEASE_BRANCH_RE
    from scripts.ci.owner_scope_roster import (
        _spec_matches_concrete_path,
        load_release_owners,
        normalize_changed_path,
    )
    from scripts.ci.release_train_common import is_hex40
except ImportError:  # pragma: no cover
    from _release_train_issue_bundle import _strip_markdown_code  # type: ignore[no-redef]
    from owner_gate_state import RELEASE_BRANCH_RE  # type: ignore[no-redef]
    from owner_scope_roster import (  # type: ignore[no-redef]
        _spec_matches_concrete_path,
        load_release_owners,
        normalize_changed_path,
    )
    from release_train_common import is_hex40  # type: ignore[no-redef]

OVERLAP_DISPOSITION_LABELS = frozenset({
    "overlap:merge",
    "overlap:replace",
    "overlap:revert-old",
})
HOLD_LABELS = frozenset({
    "do-not-merge",
    "hold",
})

_SUPERSEDES_HTML_RE = re.compile(
    r"<!--\s*aimba-supersedes-commit:\s*(.*?)\s*-->",
    re.IGNORECASE | re.DOTALL,
)
_SUPERSEDES_TRAILER_RE = re.compile(
    r"(?im)^Aimba-Supersedes-Commit:\s*(.+?)\s*$"
)
_OVERLAP_REASON_RE = re.compile(
    r"(?im)^Aimba-Overlap-Reason:\s*(.*?)\s*$"
)
_OVERLAP_DISPOSITION_RE = re.compile(
    r"(?im)^Aimba-Overlap-Disposition:\s*(merge|replace|revert-old)\s*$"
)


@dataclass(frozen=True)
class OverlapCheckResult:
    ok: bool
    status: str
    reason: str
    disposition: str = ""
    overlap_reason: str = ""
    overlapped_files: dict[str, tuple[str, ...]] = field(default_factory=dict)
    overlapped_commits: tuple[str, ...] = ()
    declared_supersedes_commits: tuple[str, ...] = ()
    missing_commits: tuple[str, ...] = ()
    extra_commits: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "reason": self.reason,
            "disposition": self.disposition,
            "overlap_reason": self.overlap_reason,
            "overlapped_files": {k: list(v) for k, v in sorted(self.overlapped_files.items())},
            "overlapped_commits": list(self.overlapped_commits),
            "declared_supersedes_commits": list(self.declared_supersedes_commits),
            "missing_commits": list(self.missing_commits),
            "extra_commits": list(self.extra_commits),
        }


def _normalize_labels(labels: Sequence[Any] | None) -> set[str]:
    out: set[str] = set()
    for lbl in labels or ():
        if isinstance(lbl, Mapping):
            name = str(lbl.get("name") or "").strip().lower()
        else:
            name = str(lbl or "").strip().lower()
        if name:
            out.add(name)
    return out


def _run_git(repo_dir: str | Path, args: Sequence[str], *, timeout: int = 60) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-c", "core.quotepath=false", *args],
        cwd=str(repo_dir),
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )


def _resolve_commit_ref(repo_dir: str | Path, ref: str) -> tuple[str | None, str | None]:
    clean = str(ref or "").strip()
    if not clean:
        return None, "empty git ref"
    proc = _run_git(repo_dir, ["rev-parse", "--verify", "--quiet", f"{clean}^{{commit}}"])
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        return None, f"unresolvable ref {clean!r}: {detail or 'not found'}"
    sha = (proc.stdout or "").strip().lower()
    if not is_hex40(sha):
        return None, f"invalid commit SHA resolved for {clean!r}: {sha!r}"
    return sha, None


def _parse_name_status_paths(output: str) -> set[str]:
    """Parse ``git diff -M --name-status`` output, keeping BOTH old and new paths for R/C."""
    paths: set[str] = set()
    for raw_line in (output or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split("\t")
        status = parts[0].strip()
        if not status:
            continue
        if (status.startswith("R") or status.startswith("C")) and len(parts) >= 3:
            old_path = parts[1].strip()
            new_path = parts[2].strip()
            if old_path:
                paths.add(old_path)
            if new_path:
                paths.add(new_path)
        elif len(parts) >= 2:
            path = parts[1].strip()
            if path:
                paths.add(path)
    return paths


def parse_supersedes_commit_tokens(pr_body: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Extract (valid_hex40_shas, invalid_tokens) from PR body supersedes markers (code stripped)."""
    valid: list[str] = []
    invalid: list[str] = []
    seen_valid: set[str] = set()
    seen_invalid: set[str] = set()
    text = _strip_markdown_code(str(pr_body or ""))
    for pat in (_SUPERSEDES_HTML_RE, _SUPERSEDES_TRAILER_RE):
        for raw in pat.findall(text):
            tokens = [tok.strip() for tok in re.split(r"[\s,]+", raw) if tok.strip()]
            if not tokens:
                marker = "<empty>"
                if marker not in seen_invalid:
                    seen_invalid.add(marker)
                    invalid.append(marker)
                continue
            for tok in tokens:
                low = tok.lower()
                if is_hex40(low):
                    if low not in seen_valid:
                        seen_valid.add(low)
                        valid.append(low)
                elif low not in seen_invalid:
                    seen_invalid.add(low)
                    invalid.append(tok)
    return tuple(valid), tuple(invalid)


def parse_overlap_reason(pr_body: str) -> str:
    """Return non-empty Aimba-Overlap-Reason value from PR body (code stripped), or empty string."""
    text = _strip_markdown_code(str(pr_body or ""))
    for match in _OVERLAP_REASON_RE.findall(text):
        reason = match.strip()
        if reason:
            return reason
    return ""


def parse_overlap_disposition_trailers(pr_body: str) -> tuple[str, ...]:
    """Return sorted unique valid Aimba-Overlap-Disposition values from PR body (code stripped)."""
    text = _strip_markdown_code(str(pr_body or ""))
    return tuple(sorted({m.strip().lower() for m in _OVERLAP_DISPOSITION_RE.findall(text)}))


def parse_overlap_disposition_trailer(pr_body: str) -> str:
    """Return single normalized Aimba-Overlap-Disposition value from PR body, or empty string."""
    vals = parse_overlap_disposition_trailers(pr_body)
    return vals[0] if len(vals) == 1 else ""


def inject_overlap_disposition_trailer(body: str, disposition: str) -> str:
    """Append Aimba-Overlap-Disposition trailer if valid and absent outside markdown code blocks."""
    disp = str(disposition or "").strip().lower()
    if disp not in ("merge", "replace", "revert-old"):
        return body
    if parse_overlap_disposition_trailers(body):
        return body
    sep = "" if (not body or body.endswith("\n")) else "\n"
    return f"{body}{sep}Aimba-Overlap-Disposition: {disp}\n"


def _default_fetch_overlap_refs(
    repo_root: Path,
    *,
    base_ref: str,
    pr_number: int,
    head_sha: str,
    expected_base_sha: str | None = None,
    timeout: int = 30,
) -> tuple[bool, str, str]:
    """Fetch fresh origin/main, origin/<base_ref>, and PR head into repo_root (Fail-Closed)."""
    pr_ref = f"refs/remotes/origin/pr-{pr_number}-head"
    base_remote_ref = f"refs/remotes/origin/{base_ref}"
    norm_expected_base: str | None = None
    if expected_base_sha is not None:
        norm_expected_base = str(expected_base_sha).strip().lower()
        if not is_hex40(norm_expected_base):
            return False, "", f"invalid or empty expected_base_sha: {expected_base_sha!r}"
    cmd = [
        "git", "-C", str(repo_root), "fetch", "--no-tags", "--quiet", "origin",
        "+refs/heads/main:refs/remotes/origin/main",
        f"+refs/heads/{base_ref}:{base_remote_ref}",
        f"+refs/pull/{pr_number}/head:{pr_ref}",
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    except Exception as exc:
        return False, "", f"git fetch raised {type(exc).__name__}: {exc}"
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()[:300]
        return False, "", f"git fetch failed (rc={proc.returncode}): {detail}"
    verify = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "--verify", "--quiet", f"{pr_ref}^{{commit}}"],
        capture_output=True, text=True, timeout=timeout, check=False,
    )
    resolved = (verify.stdout or "").strip().lower()
    if verify.returncode != 0 or resolved != head_sha.lower():
        return False, "", f"fetched {pr_ref} ({resolved[:12]!r}) does not match expected head {head_sha[:12]!r}"
    if norm_expected_base is not None:
        verify_base = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "--verify", "--quiet", f"{base_remote_ref}^{{commit}}"],
            capture_output=True, text=True, timeout=timeout, check=False,
        )
        resolved_base = (verify_base.stdout or "").strip().lower()
        if verify_base.returncode != 0 or resolved_base != norm_expected_base:
            return (
                False,
                "",
                f"fetched {base_remote_ref} ({resolved_base[:12]!r}) does not match expected base {norm_expected_base[:12]!r}",
            )
    return True, pr_ref, ""


_CROSS_DOMAIN_BARRIER_MIN_OWNERS = 3


def _check_cross_domain_barrier(
    repo_dir: str | Path,
    f_pr: set[str],
    unpromoted_shas: Sequence[str],
    owners_config_path: str | Path | None,
) -> OverlapCheckResult | None:
    """Fail closed when a PR touches >=3 non-cross-cutting business owner domains (incl. chief) on a dirty release branch."""
    explicit_cfg = owners_config_path is not None
    if not explicit_cfg and (not unpromoted_shas or not f_pr):
        return None
    cfg_path = (
        Path(owners_config_path)
        if explicit_cfg
        else Path(repo_dir) / "scripts" / "ci" / "config" / "release-owners.json"
    )
    if not cfg_path.is_file():
        return OverlapCheckResult(
            ok=False,
            status="fail_closed_invalid_owners_config",
            reason=f"Fail-Closed: owners config file not found: {str(cfg_path)!r}",
        )
    try:
        config = load_release_owners(cfg_path)
    except Exception as exc:
        return OverlapCheckResult(
            ok=False,
            status="fail_closed_invalid_owners_config",
            reason=f"Fail-Closed: invalid owners config {str(cfg_path)!r}: {exc}",
        )
    if not unpromoted_shas or not f_pr:
        return None
    owners_map = config.get("owners") or {}
    matched_business: set[str] = set()
    for raw_path in sorted(f_pr):
        norm = normalize_changed_path(raw_path)
        if not norm:
            continue
        lower = norm.lower()
        for owner_id, spec in owners_map.items():
            if not isinstance(spec, Mapping) or spec.get("cross_cutting"):
                continue
            if _spec_matches_concrete_path(norm, lower, spec):
                matched_business.add(str(owner_id).upper())
    business_owners = sorted(matched_business)
    if len(business_owners) >= _CROSS_DOMAIN_BARRIER_MIN_OWNERS:
        return OverlapCheckResult(
            ok=False,
            status="cross_domain_barrier_dirty_release",
            reason=(
                f"Fail-Closed: cross-domain barrier triggered on dirty release branch "
                f"({len(unpromoted_shas)} unpromoted commit(s)); PR touches "
                f"{len(business_owners)} non-cross-cutting business owner domain(s): "
                f"{', '.join(business_owners)}. Split the PR into <=2 business domains "
                "or wait for the current release branch to promote to main first so it enters a clean batch alone."
            ),
        )
    return None


def validate_pr_file_overlap(
    repo_dir: str | Path,
    *,
    base_ref: str,
    pr_head: str = "HEAD",
    main_ref: str = "origin/main",
    base_git_ref: str | None = None,
    labels: Sequence[Any] | None = (),
    pr_body: str = "",
    owners_config_path: str | Path | None = None,
) -> OverlapCheckResult:
    """Validate file-overlap consolidation rules for a PR targeting ``release/YYYY-MM-DD``."""
    logical_base = str(base_ref or "").strip()
    if not RELEASE_BRANCH_RE.fullmatch(logical_base):
        return OverlapCheckResult(
            ok=True,
            status="skipped_non_release_base",
            reason=f"base_ref {logical_base!r} does not match release/YYYY-MM-DD",
        )

    effective_base_ref = str(base_git_ref or f"origin/{logical_base}").strip()

    main_sha, err = _resolve_commit_ref(repo_dir, main_ref)
    if err or not main_sha:
        return OverlapCheckResult(
            ok=False,
            status="fail_closed_missing_ref",
            reason=(
                f"Fail-Closed: {err or 'missing main ref'} "
                "(ensure checkout fetches full history with fetch-depth: 0 and fetches origin/main)"
            ),
        )

    base_sha, err = _resolve_commit_ref(repo_dir, effective_base_ref)
    if err or not base_sha:
        return OverlapCheckResult(
            ok=False,
            status="fail_closed_missing_ref",
            reason=(
                f"Fail-Closed: {err or 'missing base ref'} "
                f"(ensure checkout fetches {effective_base_ref} with fetch-depth: 0)"
            ),
        )

    pr_head_sha, err = _resolve_commit_ref(repo_dir, pr_head)
    if err or not pr_head_sha:
        return OverlapCheckResult(
            ok=False,
            status="fail_closed_missing_ref",
            reason=f"Fail-Closed: {err or 'missing PR head ref'}",
        )

    # Shallow-clone fail-closed check: merge-base(main, base) must exist.
    mb_main_base = _run_git(repo_dir, ["merge-base", main_sha, base_sha])
    if mb_main_base.returncode != 0 or not is_hex40((mb_main_base.stdout or "").strip().lower()):
        detail = (mb_main_base.stderr or mb_main_base.stdout or "").strip()
        return OverlapCheckResult(
            ok=False,
            status="fail_closed_shallow_or_missing_merge_base",
            reason=(
                f"Fail-Closed: cannot compute merge-base({main_ref}, {effective_base_ref}) "
                f"({detail or 'no common ancestor'}). Repository may be shallow-cloned; "
                "re-fetch with fetch-depth: 0."
            ),
        )

    mb_base_pr = _run_git(repo_dir, ["merge-base", base_sha, pr_head_sha])
    if mb_base_pr.returncode != 0 or not is_hex40((mb_base_pr.stdout or "").strip().lower()):
        detail = (mb_base_pr.stderr or mb_base_pr.stdout or "").strip()
        return OverlapCheckResult(
            ok=False,
            status="fail_closed_shallow_or_missing_merge_base",
            reason=(
                f"Fail-Closed: cannot compute merge-base({effective_base_ref}, {pr_head}) "
                f"({detail or 'no common ancestor'}). Repository may be shallow-cloned; "
                "re-fetch with fetch-depth: 0."
            ),
        )
    pr_mb_sha = (mb_base_pr.stdout or "").strip().lower()

    # F_pr: files modified by PR (rename/copy aware, both old and new paths).
    pr_diff = _run_git(repo_dir, ["diff", "-M", "--find-renames", "--name-status", pr_mb_sha, pr_head_sha])
    if pr_diff.returncode != 0:
        detail = (pr_diff.stderr or pr_diff.stdout or "").strip()
        return OverlapCheckResult(
            ok=False,
            status="fail_closed_git_error",
            reason=f"Fail-Closed: git diff failed for PR ({pr_mb_sha[:12]}..{pr_head_sha[:12]}): {detail}",
        )
    f_pr = _parse_name_status_paths(pr_diff.stdout)

    # F_unpromoted: files modified by commits in main..base_ref mapped to exact 40-hex SHAs.
    rev = _run_git(repo_dir, ["rev-list", "--reverse", f"{main_sha}..{base_sha}"])
    if rev.returncode != 0:
        detail = (rev.stderr or rev.stdout or "").strip()
        return OverlapCheckResult(
            ok=False,
            status="fail_closed_git_error",
            reason=f"Fail-Closed: git rev-list failed for {main_ref}..{effective_base_ref}: {detail}",
        )
    unpromoted_shas = [ln.strip().lower() for ln in (rev.stdout or "").splitlines() if ln.strip()]
    file_to_commits: dict[str, list[str]] = {}
    for sha in unpromoted_shas:
        if not is_hex40(sha):
            return OverlapCheckResult(
                ok=False,
                status="fail_closed_git_error",
                reason=f"Fail-Closed: invalid commit SHA in unpromoted range: {sha!r}",
            )
        dt = _run_git(
            repo_dir,
            ["diff-tree", "-M", "--find-renames", "--no-commit-id", "-r", "--name-status", "-m", "--first-parent", sha],
        )
        if dt.returncode != 0:
            detail = (dt.stderr or dt.stdout or "").strip()
            return OverlapCheckResult(
                ok=False,
                status="fail_closed_git_error",
                reason=f"Fail-Closed: git diff-tree failed for {sha[:12]}: {detail}",
            )
        for path in _parse_name_status_paths(dt.stdout):
            commits = file_to_commits.setdefault(path, [])
            if sha not in commits:
                commits.append(sha)

    overlapped_paths = sorted(f_pr & set(file_to_commits.keys()))
    label_set = _normalize_labels(labels)
    all_overlap_labels = sorted(lb for lb in label_set if lb.startswith("overlap:"))
    valid_overlap_labels = sorted(lb for lb in label_set if lb in OVERLAP_DISPOSITION_LABELS)
    unknown_overlap_labels = sorted(lb for lb in all_overlap_labels if lb not in OVERLAP_DISPOSITION_LABELS)
    hold_present = sorted(lb for lb in label_set if lb in HOLD_LABELS)

    barrier_err = _check_cross_domain_barrier(repo_dir, f_pr, unpromoted_shas, owners_config_path)
    if barrier_err is not None:
        return barrier_err

    # No overlap case: pass ONLY if no overlap:* label is present.
    if not overlapped_paths:
        if all_overlap_labels:
            return OverlapCheckResult(
                ok=False,
                status="stale_overlap_label",
                reason=(
                    f"Fail-Closed: no file overlap detected with {main_ref}..{effective_base_ref}, "
                    f"but stale/dirty overlap label(s) present: {', '.join(all_overlap_labels)}"
                ),
            )
        return OverlapCheckResult(
            ok=True,
            status="no_overlap",
            reason=f"no file overlap with {main_ref}..{effective_base_ref}",
        )

    overlapped_map = {path: tuple(file_to_commits[path]) for path in overlapped_paths}
    overlapped_commits = tuple(
        sha for sha in unpromoted_shas if any(sha in file_to_commits[p] for p in overlapped_paths)
    )
    overlapped_commit_set = set(overlapped_commits)

    # Hold/withdraw takes precedence.
    if hold_present:
        return OverlapCheckResult(
            ok=False,
            status="held_pending_manual_resolution",
            reason=(
                f"Fail-Closed: PR overlaps unpromoted file(s) ({', '.join(overlapped_paths)}) "
                f"and is held/withdrawn pending manual resolution (label(s): {', '.join(hold_present)})"
            ),
            overlapped_files=overlapped_map,
            overlapped_commits=overlapped_commits,
        )

    if unknown_overlap_labels:
        return OverlapCheckResult(
            ok=False,
            status="invalid_overlap_label",
            reason=(
                f"Fail-Closed: unknown overlap label(s): {', '.join(unknown_overlap_labels)}; "
                f"must use exactly one of: {', '.join(sorted(OVERLAP_DISPOSITION_LABELS))}"
            ),
            overlapped_files=overlapped_map,
            overlapped_commits=overlapped_commits,
        )

    if len(valid_overlap_labels) != 1:
        return OverlapCheckResult(
            ok=False,
            status="invalid_overlap_label_count",
            reason=(
                f"Fail-Closed: PR overlaps {len(overlapped_paths)} file(s) "
                f"({', '.join(overlapped_paths)}) touching {len(overlapped_commits)} unpromoted commit(s); "
                f"expected exactly 1 label from {{{', '.join(sorted(OVERLAP_DISPOSITION_LABELS))}}}, "
                f"got {len(valid_overlap_labels)}"
                + (f" ({', '.join(valid_overlap_labels)})" if valid_overlap_labels else "")
            ),
            overlapped_files=overlapped_map,
            overlapped_commits=overlapped_commits,
        )

    disposition_label = valid_overlap_labels[0]
    disposition = disposition_label.split(":", 1)[1]

    trailer_dispositions = parse_overlap_disposition_trailers(pr_body)
    if len(trailer_dispositions) > 1 or (trailer_dispositions and trailer_dispositions[0] != disposition):
        return OverlapCheckResult(
            ok=False,
            status="conflicting_overlap_disposition_trailer",
            reason=(
                f"Fail-Closed: PR body Aimba-Overlap-Disposition ({', '.join(trailer_dispositions)!r}) "
                f"conflicts with label {disposition_label!r}"
            ),
            disposition=disposition,
            overlapped_files=overlapped_map,
            overlapped_commits=overlapped_commits,
        )

    declared_shas, invalid_tokens = parse_supersedes_commit_tokens(pr_body)
    if invalid_tokens:
        return OverlapCheckResult(
            ok=False,
            status="invalid_supersedes_commit_sha",
            reason=(
                "Fail-Closed: invalid Aimba-Supersedes-Commit SHA token(s): "
                f"{', '.join(invalid_tokens)} (must be exact 40-hex commit SHAs)"
            ),
            disposition=disposition,
            overlapped_files=overlapped_map,
            overlapped_commits=overlapped_commits,
            declared_supersedes_commits=declared_shas,
        )

    declared_set = set(declared_shas)
    missing = tuple(sha for sha in overlapped_commits if sha not in declared_set)
    extra = tuple(sha for sha in declared_shas if sha not in overlapped_commit_set)

    if missing:
        return OverlapCheckResult(
            ok=False,
            status="missing_supersedes_commit_sha",
            reason=(
                "Fail-Closed: PR body missing Aimba-Supersedes-Commit declaration(s) for "
                f"overlapped unpromoted commit(s): {', '.join(missing)}"
            ),
            disposition=disposition,
            overlapped_files=overlapped_map,
            overlapped_commits=overlapped_commits,
            declared_supersedes_commits=declared_shas,
            missing_commits=missing,
            extra_commits=extra,
        )

    if extra:
        return OverlapCheckResult(
            ok=False,
            status="unknown_supersedes_commit_sha",
            reason=(
                "Fail-Closed: PR body references unknown/non-overlapped "
                f"Aimba-Supersedes-Commit SHA(s): {', '.join(extra)}"
            ),
            disposition=disposition,
            overlapped_files=overlapped_map,
            overlapped_commits=overlapped_commits,
            declared_supersedes_commits=declared_shas,
            extra_commits=extra,
        )

    overlap_reason = parse_overlap_reason(pr_body)
    if not overlap_reason:
        return OverlapCheckResult(
            ok=False,
            status="missing_overlap_reason",
            reason=(
                "Fail-Closed: PR body must include a non-empty "
                "'Aimba-Overlap-Reason: <reason>' line when overlapping unpromoted files"
            ),
            disposition=disposition,
            overlapped_files=overlapped_map,
            overlapped_commits=overlapped_commits,
            declared_supersedes_commits=declared_shas,
        )

    return OverlapCheckResult(
        ok=True,
        status="overlap_declared_valid",
        reason=(
            f"overlap resolved via {disposition_label} covering "
            f"{len(overlapped_commits)} unpromoted commit(s) across {len(overlapped_paths)} file(s)"
        ),
        disposition=disposition,
        overlap_reason=overlap_reason,
        overlapped_files=overlapped_map,
        overlapped_commits=overlapped_commits,
        declared_supersedes_commits=declared_shas,
    )


def _load_github_event_defaults(event_path: str) -> tuple[str, list[str], str, str | None]:
    clean_path = str(event_path or "").strip()
    if not clean_path:
        return "", [], "", None
    try:
        raw_text = Path(clean_path).read_text(encoding="utf-8")
    except OSError as exc:
        return "", [], "", f"unable to read event file {clean_path!r}: {exc}"
    try:
        payload = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        return "", [], "", f"invalid JSON in event file {clean_path!r}: {exc}"
    pr = payload.get("pull_request") if isinstance(payload, Mapping) else None
    if not isinstance(pr, Mapping):
        return "", [], "", f"event file {clean_path!r} is missing 'pull_request' object"
    base = pr.get("base")
    base_ref = str(base.get("ref") or "").strip() if isinstance(base, Mapping) else ""
    labels = [
        str(lbl.get("name") or "").strip()
        for lbl in (pr.get("labels") or ())
        if isinstance(lbl, Mapping) and str(lbl.get("name") or "").strip()
    ]
    body = str(pr.get("body") or "")
    return base_ref, labels, body, None


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="CI File-Overlap Consolidation Gate for release/YYYY-MM-DD PRs",
    )
    parser.add_argument("--repo-dir", default=".", help="Path to git repository root")
    parser.add_argument("--base-ref", default="", help="PR base branch name (e.g. release/2026-12-19)")
    parser.add_argument("--base-git-ref", default="", help="Optional git ref override for base branch")
    parser.add_argument("--pr-head", default="HEAD", help="PR head git ref or SHA (default: HEAD)")
    parser.add_argument("--main-ref", default="origin/main", help="Main branch git ref (default: origin/main)")
    parser.add_argument(
        "--event-path",
        default=None,
        help="Path to GitHub event JSON payload (defaults to GITHUB_EVENT_PATH env var)",
    )
    parser.add_argument(
        "--owners-config",
        default=None,
        help="Optional path to release-owners.json for cross-domain barrier check",
    )
    parser.add_argument(
        "--label",
        dest="labels",
        action="append",
        default=None,
        help="PR label (repeatable)",
    )
    parser.add_argument("--labels", dest="labels_csv", default="", help="Comma-separated PR labels")
    parser.add_argument("--pr-body", default=None, help="PR body text")
    parser.add_argument("--pr-body-file", default="", help="Path to file containing PR body text")
    parser.add_argument("--json", action="store_true", help="Emit JSON result to stdout")
    args = parser.parse_args(list(argv) if argv is not None else None)

    event_path = (
        args.event_path
        if args.event_path is not None
        else os.environ.get("GITHUB_EVENT_PATH", "").strip()
    )
    ev_base, ev_labels, ev_body, ev_err = _load_github_event_defaults(event_path)
    if ev_err is not None:
        fail_res = OverlapCheckResult(
            ok=False,
            status="fail_closed_invalid_event_payload",
            reason=f"Fail-Closed: {ev_err}",
        )
        if args.json:
            print(json.dumps(fail_res.to_dict(), sort_keys=True))
        else:
            print(f"[{fail_res.status}] {fail_res.reason}", file=sys.stderr)
        return 1

    base_ref = args.base_ref or ev_base
    if args.labels is not None:
        labels = list(args.labels)
    elif args.labels_csv:
        labels = [item.strip() for item in args.labels_csv.split(",") if item.strip()]
    else:
        labels = ev_labels

    if args.pr_body_file:
        try:
            pr_body = Path(args.pr_body_file).read_text(encoding="utf-8")
        except OSError as exc:
            print(f"Fail-Closed: unable to read --pr-body-file {args.pr_body_file!r}: {exc}", file=sys.stderr)
            return 1
    elif args.pr_body is not None:
        pr_body = args.pr_body
    else:
        pr_body = ev_body

    if args.owners_config is not None and not args.owners_config.strip():
        fail_res = OverlapCheckResult(
            ok=False,
            status="fail_closed_invalid_owners_config",
            reason=f"Fail-Closed: empty --owners-config value: {args.owners_config!r}",
        )
        if args.json:
            print(json.dumps(fail_res.to_dict(), sort_keys=True))
        else:
            print(f"[{fail_res.status}] {fail_res.reason}", file=sys.stderr)
        return 1

    result = validate_pr_file_overlap(
        args.repo_dir,
        base_ref=base_ref,
        pr_head=args.pr_head,
        main_ref=args.main_ref,
        base_git_ref=args.base_git_ref or None,
        labels=labels,
        pr_body=pr_body,
        owners_config_path=Path(args.owners_config) if args.owners_config is not None else None,
    )
    if args.json:
        print(json.dumps(result.to_dict(), sort_keys=True))
    else:
        stream = sys.stdout if result.ok else sys.stderr
        print(f"[{result.status}] {result.reason}", file=stream)
    return 0 if result.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

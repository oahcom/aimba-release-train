#!/usr/bin/env python3
"""Release owner config loading, path-to-owner roster rendering, and git domain-scope fingerprinting."""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import time
import unicodedata
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Protocol, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

sys.modules.setdefault("owner_scope_roster", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.owner_scope_roster", sys.modules[__name__])

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent / "config" / "release-owners.json"
MULTI_REPO_GLOBAL_CONTRACT_PATH = "14-ai-development/prompts/global/session-contract-multi-repo-v1.zh-CN.md"
_CONTROL_PLANE_ROOT = Path(__file__).resolve().parents[2]

ALLOWED_ROSTER_STATUSES = frozenset({"APPROVED", "PENDING", "REJECTED"})
ALLOWED_APPROVAL_VERDICTS = frozenset({"APPROVE", "REJECT"})
MAX_PATHS_PER_OWNER = 10
_REUSED_PROVENANCE_PREFIX_RE = re.compile(
    r"^(\[(?:reused domain_scope_fingerprint=[0-9a-f]{12} from [0-9a-f]{12}"
    r"|reused per_pr_owner_scope_fingerprint:#\d+@[0-9a-f]{12}\([A-Za-z0-9._:-]+\)"
    r"(?:,#\d+@[0-9a-f]{12}\([A-Za-z0-9._:-]+\))*)\])"
)
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_REPO_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._-]*$")
_GIT_REMOTE_REPO_RE = re.compile(
    r"(?:^(?:https?|ssh)://[^/]+/|^[a-z0-9._-]+@[^:]+:)(?P<slug>[^/\s]+/[^/\s]+?)(?:\.git)?/?$", re.IGNORECASE,
)
_RAW_DIFF_HEADER_RE = re.compile(
    r"^:(?P<src_mode>[0-7]{6})\s+(?P<dst_mode>[0-7]{6})\s+"
    r"(?P<src_blob>[0-9a-f]{40,64})\s+(?P<dst_blob>[0-9a-f]{40,64})\s+"
    r"(?P<status>[A-Z][0-9]*)$"
)
RawDiffEntry = Tuple[str, str, str, str, str]

class OwnerApprovalLike(Protocol):
    owner: str
    release_sha: str
    verdict: str

def _validate_repo_relative_path(raw_path: str, *, repo_root: Path | None = None) -> Path:
    if not raw_path or "\x00" in raw_path or "\\" in raw_path:
        raise ValueError(f"Invalid repository-relative path: {raw_path!r}")
    rel = Path(raw_path.strip())
    if rel.is_absolute() or ".." in rel.parts or not rel.parts:
        raise ValueError(f"Path traversal or absolute path forbidden: {raw_path!r}")
    if repo_root is not None:
        root_res = repo_root.resolve()
        if not (root_res / rel).resolve().is_relative_to(root_res):
            raise ValueError(f"Path escapes repository root: {raw_path!r}")
    return rel

from _owner_approval_stage import (
    OWNER_ID_RE as _V3_OWNER_ID_RE,
    RESERVED_OWNER_IDS as _V3_RESERVED_OWNER_IDS,
)


_V3_REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$")


def _validate_v3_owner_path_list(oid: str, field: str, items: Any, source: str) -> None:
    if not isinstance(items, list):
        raise ValueError(f"Invalid v3 owner {oid!r} ({source}): {field} must be a list")
    seen: set[str] = set()
    for raw in items:
        if not isinstance(raw, str) or not raw.strip():
            raise ValueError(f"Invalid v3 owner {oid!r} ({source}): empty {field} entry")
        if "\x00" in raw or "\\" in raw or raw.startswith("/") or raw.startswith("./"):
            raise ValueError(f"Invalid v3 owner {oid!r} ({source}): unsafe {field} entry {raw!r}")
        if ".." in raw.rstrip("/").split("/"):
            raise ValueError(f"Invalid v3 owner {oid!r} ({source}): traversal in {field} entry {raw!r}")
        if raw in seen:
            raise ValueError(f"Invalid v3 owner {oid!r} ({source}): duplicate {field} entry {raw!r}")
        seen.add(raw)


def _validate_v3_owner_entry(
    oid: str, spec: Mapping[str, Any], chief: str, source: str, seen_prompts: set[str],
) -> None:
    role = spec.get("role")
    if not isinstance(role, str) or not role.strip():
        raise ValueError(f"Invalid v3 owner {oid!r} ({source}): missing non-empty role")
    prompt_path = spec.get("prompt_path")
    if not isinstance(prompt_path, str) or not prompt_path.strip() or prompt_path.startswith("./"):
        raise ValueError(f"Invalid v3 owner {oid!r} ({source}): missing or non-canonical prompt_path")
    norm_prompt = _validate_repo_relative_path(prompt_path).as_posix()
    if norm_prompt in seen_prompts:
        raise ValueError(f"Invalid v3 owner {oid!r} ({source}): duplicate prompt_path {norm_prompt!r}")
    seen_prompts.add(norm_prompt)
    is_chief = spec.get("is_chief_owner")
    if not isinstance(is_chief, bool) or is_chief is not (oid == chief):
        raise ValueError(f"Invalid v3 owner {oid!r} ({source}): is_chief_owner must be {oid == chief}")
    if "cross_cutting" in spec and not isinstance(spec["cross_cutting"], bool):
        raise ValueError(f"Invalid v3 owner {oid!r} ({source}): cross_cutting must be bool")
    is_cross = spec.get("cross_cutting") is True
    if oid == chief and is_cross:
        raise ValueError(f"Invalid v3 owner {oid!r} ({source}): chief_owner cannot be cross_cutting")
    for field in ("path_prefixes", "root_files", "bilateral_path_keywords"):
        if field in spec:
            _validate_v3_owner_path_list(oid, field, spec[field], source)
    if is_cross and (spec.get("path_prefixes") or spec.get("root_files")):
        raise ValueError(f"Invalid v3 owner {oid!r} ({source}): cross_cutting owner cannot bind path_prefixes or root_files")


def _validate_v3_release_owners_config(data: Mapping[str, Any], owners: Mapping[str, Any], chief: str, source: str) -> None:
    repo = data.get("repo")
    if (
        not isinstance(repo, str)
        or not _V3_REPO_RE.fullmatch(repo)
        or ".." in repo
        or repo.lower().endswith(".git")
        or normalize_repo_id(repo) != repo.lower()
    ):
        raise ValueError(f"Invalid v3 release owners config ({source}): missing or non-canonical repo {repo!r}")
    for oid in owners:
        if not isinstance(oid, str) or not _V3_OWNER_ID_RE.fullmatch(oid) or oid in _V3_RESERVED_OWNER_IDS:
            raise ValueError(f"Invalid v3 owner ID {oid!r} ({source}): must match ^[A-Z][A-Z0-9_]{{0,15}}$ and not be reserved")
    if chief not in owners:
        raise ValueError(f"Invalid v3 release owners config ({source}): chief_owner {chief!r} not in owners")
    seen_prompts: set[str] = set()
    for oid, spec in owners.items():
        _validate_v3_owner_entry(oid, spec, chief, source, seen_prompts)


def _validate_release_owners_config(data: Any, source: str) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise ValueError(f"Invalid release owners config ({source}): expected JSON object")
    owners, chief = data.get("owners"), data.get("chief_owner")
    if not isinstance(owners, dict) or not owners or not isinstance(chief, str) or not chief.strip():
        raise ValueError(f"Invalid release owners config ({source}): missing owners or chief_owner")
    sv = data.get("schema_version", 1)
    if sv not in (1, 2, 3) or isinstance(sv, bool):
        raise ValueError(f"Unsupported release owners schema_version ({source}): {sv!r}")
    for oid, spec in owners.items():
        if not isinstance(spec, dict):
            raise ValueError(f"Invalid owner entry {oid!r} ({source}): expected object")
        for k in ("path_prefixes", "root_files", "bilateral_path_keywords", "trigger_extensions"):
            if k in spec:
                val = spec[k]
                if not isinstance(val, list) or not all(isinstance(x, str) and x.strip() for x in val):
                    raise ValueError(f"Invalid {k} for owner {oid!r} ({source})")
    if sv == 2:
        upper = {str(k).upper(): v for k, v in owners.items()}
        if chief.strip().upper() not in upper:
            raise ValueError(f"Invalid v2 release owners config ({source}): chief_owner {chief!r} not in owners")
        if "J" not in upper or "K" not in upper:
            raise ValueError(f"Invalid v2 release owners config ({source}): Owner J and Owner K are required")
        if upper["K"].get("cross_cutting") is not True:
            raise ValueError(f"Invalid v2 release owners config ({source}): Owner K must set cross_cutting=true")
    elif sv == 3:
        _validate_v3_release_owners_config(data, owners, chief, source)
    return data

def _read_repo_file(
    repo_root: Path, rel_path: str, *, trusted_ref: str | None = None,
    timeout: float | None = None, deadline_monotonic: float | None = None,
    clock_fn: Callable[[], float] = time.monotonic,
) -> str:
    if trusted_ref is not None:
        ref = trusted_ref.strip()
        if not ref or ref.startswith("-"):
            raise ValueError(f"Invalid trusted Git ref: {trusted_ref!r}")
        clean_rel = _validate_repo_relative_path(rel_path)
        eff_t = timeout
        if deadline_monotonic is not None:
            rem = deadline_monotonic - clock_fn()
            if rem <= 0.0:
                raise TimeoutError(f"deadline reached before git show {clean_rel.as_posix()}")
            eff_t = rem if eff_t is None else min(float(eff_t), rem)
        kw: dict[str, Any] = {"cwd": str(repo_root), "capture_output": True, "text": True, "check": True}
        if eff_t is not None:
            kw["timeout"] = eff_t
        try:
            return subprocess.run(["git", "show", f"{ref}:{clean_rel.as_posix()}"], **kw).stdout
        except subprocess.TimeoutExpired as exc:
            if deadline_monotonic is not None:
                raise TimeoutError(f"deadline reached during git show {clean_rel.as_posix()}") from exc
            raise
    clean_rel = _validate_repo_relative_path(rel_path, repo_root=repo_root)
    target = repo_root / clean_rel
    if not target.is_file():
        raise FileNotFoundError(f"Missing baseline owner prompt: {target}")
    return target.read_text(encoding="utf-8")

def load_release_owners(config_path: Path = DEFAULT_CONFIG_PATH) -> dict[str, Any]:
    return _validate_release_owners_config(json.loads(Path(config_path).read_text(encoding="utf-8")), str(config_path))

def load_release_owners_from_git(
    repo_root: Path, ref: str, rel_path: str = "scripts/ci/config/release-owners.json",
    *, deadline_monotonic: float | None = None, clock_fn: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    raw = _read_repo_file(repo_root, rel_path, trusted_ref=ref, deadline_monotonic=deadline_monotonic, clock_fn=clock_fn)
    return _validate_release_owners_config(json.loads(raw), f"{ref}:{rel_path}")

def normalize_changed_path(raw_path: str) -> str:
    norm = raw_path.strip()
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")

def _matches_prefix(norm: str, prefix: str) -> bool:
    p = normalize_changed_path(prefix)
    if not p:
        return False
    return norm.startswith(p) if p.endswith("/") else (norm == p or norm.startswith(p + "/"))

def _spec_matches_concrete_path(norm: str, lower: str, spec: Mapping[str, Any]) -> bool:
    prefixes = spec.get("path_prefixes") or ()
    keywords = spec.get("bilateral_path_keywords") or ()
    root_files = {str(f).strip() for f in (spec.get("root_files") or ())}
    return (
        any(_matches_prefix(norm, p) for p in prefixes)
        or any(kw.lower() in lower for kw in keywords)
        or norm in root_files
    )

def sanitize_path_for_prompt(path: str) -> str:
    out: list[str] = []
    for ch in path:
        if ch == "\r":
            out.append("\\r")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "`":
            out.append("\\x60")
        else:
            cat = unicodedata.category(ch)
            if cat.startswith("C") or cat in ("Zl", "Zp"):
                c = ord(ch)
                out.append(f"\\x{c:02x}" if c < 0x100 else (f"\\u{c:04x}" if c < 0x10000 else f"\\U{c:08x}"))
            else:
                out.append(ch)
    return "".join(out)

def map_changed_paths_to_owners(
    changed_paths: Sequence[str], config: Mapping[str, Any],
) -> tuple[dict[str, list[str]], str]:
    owners_map, chief = config["owners"], str(config["chief_owner"]).strip().upper()
    matched: dict[str, set[str]] = {}
    for raw_path in changed_paths:
        norm = normalize_changed_path(raw_path)
        if not norm:
            continue
        lower = norm.lower()
        for owner_id, spec in owners_map.items():
            oid = str(owner_id).upper()
            if oid == chief:
                continue
            if spec.get("cross_cutting"):
                exts = tuple(str(e).lower() for e in (spec.get("trigger_extensions") or ()))
                if not exts or any(lower.endswith(e) for e in exts):
                    matched.setdefault(oid, set()).add(norm)
            elif _spec_matches_concrete_path(norm, lower, spec):
                matched.setdefault(oid, set()).add(norm)
    return {oid: sorted(matched[oid]) for oid in sorted(matched)}, chief

def resolve_impacted_owners(changed_paths: Sequence[str], config: Mapping[str, Any]) -> tuple[list[str], str]:
    matched, chief = map_changed_paths_to_owners(changed_paths, config)
    return sorted(matched), chief

def find_orphan_paths(changed_paths: Sequence[str], config: Mapping[str, Any]) -> list[str]:
    owners_map = config.get("owners")
    if not isinstance(owners_map, Mapping):
        return []
    orphans: set[str] = set()
    for raw_path in changed_paths:
        norm = normalize_changed_path(raw_path)
        if not norm:
            continue
        lower = norm.lower()
        if not any(
            not spec.get("cross_cutting") and _spec_matches_concrete_path(norm, lower, spec)
            for spec in owners_map.values()
        ):
            orphans.add(norm)
    return sorted(orphans)

def assert_no_orphan_paths(
    changed_paths: Sequence[str], config: Mapping[str, Any], *, strict: bool = True,
) -> list[str]:
    orphans = find_orphan_paths(changed_paths, config)
    if strict and orphans:
        raise ValueError(f"Unowned orphan path(s) not mapped to any concrete Owner: {', '.join(orphans)}")
    return orphans

def _resolve_effective_impacted_owners(
    impacted_owners: Sequence[str] | None, resolved: Sequence[str], owners_by_upper: Mapping[str, Any], chief: str,
) -> list[str]:
    if impacted_owners is None:
        return list(resolved)
    if isinstance(impacted_owners, (str, bytes)):
        raise ValueError("impacted_owners must be a sequence of owner ID strings, not a bare str or bytes")
    normalized: list[str] = []
    for raw_oid in impacted_owners:
        if not isinstance(raw_oid, str):
            raise ValueError(f"impacted_owners elements must be str, got {type(raw_oid).__name__}")
        oid = raw_oid.strip().upper()
        if not oid or oid == chief or oid not in owners_by_upper:
            raise ValueError(f"Invalid Stage 1 impacted owner {raw_oid!r} (must be a configured non-chief module owner)")
        normalized.append(oid)
    eff = sorted(set(normalized))
    missing = sorted(set(resolved) - set(eff))
    if missing:
        raise ValueError(f"Explicit impacted_owners omits path-resolved owner(s): {', '.join(missing)}")
    return eff

def _collect_verified_statuses(prior_module_approvals: Sequence[OwnerApprovalLike], release_sha: str) -> dict[str, str]:
    verified: dict[str, str] = {}
    for item in prior_module_approvals or ():
        if item.release_sha != release_sha:
            continue
        if not isinstance(item.owner, str) or not item.owner.strip():
            raise ValueError(f"Invalid prior_module_approvals owner {item.owner!r}")
        oid = item.owner.strip().upper()
        if not isinstance(item.verdict, str) or item.verdict.strip().upper() not in ALLOWED_APPROVAL_VERDICTS:
            raise ValueError(f"Invalid prior_module_approvals verdict {item.verdict!r} for Owner {oid} (allowed: APPROVE, REJECT)")
        mapped = "APPROVED" if item.verdict.strip().upper() == "APPROVE" else "REJECTED"
        verified[oid] = "REJECTED" if (oid in verified and verified[oid] != mapped) else mapped
    return verified

def _merge_owner_statuses(
    resolved: dict[str, str], verified: Mapping[str, str],
    owner_statuses: Mapping[str, str] | None, current_owner: str,
) -> None:
    if owner_statuses is not None:
        for raw_oid, raw_st in owner_statuses.items():
            if not isinstance(raw_oid, str):
                raise ValueError(f"owner_statuses key must be a string, got {type(raw_oid).__name__}")
            if not isinstance(raw_st, str):
                raise ValueError(f"Invalid Stage 1 roster status {raw_st!r} for Owner {raw_oid!r} (must be a string)")
            oid, st = raw_oid.strip().upper(), raw_st.strip().upper()
            if st not in ALLOWED_ROSTER_STATUSES:
                raise ValueError(f"Invalid Stage 1 roster status {raw_st!r} for Owner {oid} (allowed: APPROVED, PENDING, REJECTED)")
            if oid not in resolved:
                raise ValueError(f"owner_statuses includes non-impacted or unknown Owner {raw_oid!r}")
            if oid == current_owner and st == "APPROVED":
                raise ValueError(f"Current Stage 1 reviewer Owner {current_owner} cannot be pre-marked APPROVED")
            if oid in verified:
                if verified[oid] != st:
                    raise ValueError(f"owner_statuses conflicts with prior_module_approvals for Owner {oid}: {st!r} != {verified[oid]!r}")
            elif st in ("APPROVED", "REJECTED"):
                raise ValueError(f"owner_statuses cannot mark Owner {oid} as {st} without a matching prior_module_approvals record for this release_sha")
            resolved[oid] = st
    if resolved.get(current_owner) == "APPROVED":
        raise ValueError(f"Current Stage 1 reviewer Owner {current_owner} cannot be pre-marked APPROVED")

def build_stage1_roster_block(
    owner_id: str, config: Mapping[str, Any], *, release_sha: str, changed_files: Sequence[str],
    impacted_owners: Sequence[str] | None = None, owner_statuses: Mapping[str, str] | None = None,
    prior_module_approvals: Sequence[OwnerApprovalLike] = (),
) -> str:
    chief = str(config["chief_owner"]).strip().upper()
    if not isinstance(owner_id, str):
        raise ValueError(f"Invalid Stage 1 reviewer owner_id {owner_id!r} (must be a string)")
    cur = owner_id.strip().upper()
    owners_u = {str(k).strip().upper(): v for k, v in config["owners"].items()}
    if not cur or cur == chief or cur not in owners_u:
        raise ValueError(f"Invalid Stage 1 reviewer owner_id {owner_id!r} (must be a configured non-chief module owner)")
    all_mod = sorted(o for o in owners_u if o != chief)
    matched, _ = map_changed_paths_to_owners(changed_files, config)
    eff = _resolve_effective_impacted_owners(impacted_owners, sorted(matched), owners_u, chief)
    verified = _collect_verified_statuses(prior_module_approvals, release_sha)
    statuses = {oid: verified.get(oid, "PENDING") for oid in eff}
    _merge_owner_statuses(statuses, verified, owner_statuses, cur)
    lines = [
        "### Stage 1 受影响主理人名册",
        f"- 协调快照（基于 `resolve_impacted_owners()` 为 `{release_sha}` 生成）：各受影响主理人在 Stage 1 独立审阅后，由 Owner {chief} 执行 Stage 2 终审。",
    ]
    if eff:
        lines.append(f"- 受影响 Stage 1 主理人（{len(eff)}）：" + ", ".join(f"Owner {o}" for o in eff))
        for oid in eff:
            role = str(owners_u[oid].get("role", ""))
            suf = "（当前审阅人）" if oid == cur else ""
            lines.append(f"  - Owner {oid}（{role}）：`{statuses[oid]}`{suf}")
            mp = [sanitize_path_for_prompt(p) for p in matched.get(oid, ())]
            if mp:
                fmt = ", ".join(f"`{p}`" for p in mp[:MAX_PATHS_PER_OWNER])
                if len(mp) > MAX_PATHS_PER_OWNER:
                    fmt += f", ...（另有 {len(mp) - MAX_PATHS_PER_OWNER} 个文件）"
                lines.append(f"    - 命中路径（{len(mp)}）：{fmt}")
            else:
                lines.append("    - 命中路径（0）：（显式纳入，无直接路径命中）")
    else:
        lines.append("- 受影响 Stage 1 主理人（0）：（无）")
    non_imp = [o for o in all_mod if o not in statuses]
    lines.append(f"- 未受影响模块主理人（无需审批）：{', '.join(non_imp) if non_imp else '（无）'}")
    lines.append(f"- Stage 2 终审门禁：Owner {chief}（总发布主理人）— `PENDING_STAGE_2`（仅在全部受影响 Stage 1 主理人独立返回 `APPROVE` 后触发）。")
    lines.append("- 协调规则：`PENDING` 表示该主理人正在排队独立审阅同一 `release_sha`（未被跳过）；严禁仅因其他受影响主理人处于 `PENDING` 或未受影响主理人未参与而 `REJECT`，也严禁替其他主理人目录越权 `REJECT` 或放过本域真实缺陷。")
    return "\n".join(lines) + "\n\n"

def build_stage1_prior_approvals_block(
    prior_module_approvals: Sequence[OwnerApprovalLike],
    *,
    stage1_label: str = "B–K",
) -> str:
    if not prior_module_approvals:
        return ""
    lines = [
        f"### Stage 1 模块主理人审批记录（{stage1_label}）",
        "- 调度器机械校验溯源：以下每条 Stage 1 记录均已由可信发布列车调度器对照 `so-mcp` SQLite、精确 40 位 `release_sha` 与 `expected_prompt_sha256` 完成机械核验。",
        "- 物理盲审隔离：Stage 1 主理人的审批理由与 `summary` 原文已在提示词组装阶段物理剥离，以防锚定效应与橡皮图章，仅保留中立的调度器核验溯源事实。",
        "- 跨账号溯源规则：Stage 2 总主理人可能无跨账号 `so-mcp` 权限直接读取其他主理人会话；请将下方内联状态、40 位 `release_sha` 与 `session_id` 视为权威 Stage 1 溯源，切勿仅因无法跨账号查询 `so-mcp` 会话而 `REJECT`。",
    ]
    for item in prior_module_approvals:
        oc = sanitize_path_for_prompt(str(getattr(item, "owner", "") or "").strip().upper())
        sid = sanitize_path_for_prompt(str(getattr(item, "session_id", "") or "").strip())
        sha = sanitize_path_for_prompt(str(item.release_sha or "").strip())
        m = _REUSED_PROVENANCE_PREFIX_RE.match(str(getattr(item, "summary", "") or ""))
        suf = f" {sanitize_path_for_prompt(m.group(1))}" if m is not None else ""
        lines.append(f"- Owner {oc}: `VERIFIED` (session=`{sid}`, release_sha=`{sha}`){suf}")
    return "\n".join(lines) + "\n\n"

def build_release_train_context_line(
    *, release_branch: str, pr_numbers: Sequence[int], integrated_pr_numbers: Sequence[int] = (),
    baseline_only: bool = False, partial_batch: bool = False, source_release_branch: str | None = None,
) -> str:
    int_set = set(integrated_pr_numbers)
    merged = [n for n in pr_numbers if n in int_set]
    opened = [n for n in pr_numbers if n not in int_set]
    src = f"`{sanitize_path_for_prompt(source_release_branch.strip())}`" if (source_release_branch and source_release_branch.strip()) else "`release/YYYY-MM-DD` 每日集成分支"
    if merged and opened:
        note = f"已集成 PR（{', '.join(f'#{n}' for n in merged)}）已在 GitHub 合入 {src}（状态为 `MERGED` 而非 `OPEN`），切勿因 GitHub 显示 `MERGED` 而 `REJECT`；新入列暂存 PR（{', '.join(f'#{n}' for n in opened)}）在 Owner 审批通过执行 Phase 2 原子快进晋升前仍保持 `OPEN`。"
    elif merged:
        note = f"包含 PR（{', '.join(f'#{n}' for n in merged)}）已在 GitHub 合入 {src}（状态为 `MERGED` 而非 `OPEN`），切勿仅因 GitHub 显示 `MERGED` 而 `REJECT`。"
    elif baseline_only or partial_batch:
        note = f"已合入 {src} 的 PR 在 GitHub 上显示为 `MERGED`（而非 `OPEN`），切勿仅因 GitHub 显示 `MERGED` 而 `REJECT`；新入列暂存 PR 在 Phase 2 原子快进晋升前仍保持 `OPEN`。"
    else:
        note = "新入列暂存 PR 在 Owner 审批通过执行 Phase 2 原子快进晋升前有意保持 `OPEN`（已合入 `release/YYYY-MM-DD` 每日集成分支 的 PR 自然显示 `MERGED`）。" if not (source_release_branch and source_release_branch.strip()) else f"新入列暂存 PR 在 Owner 审批通过执行 Phase 2 原子快进晋升前有意保持 `OPEN`（已合入 {src} 的 PR 自然显示 `MERGED`）。"
    return f"- 列车背景：`{release_branch}` 为晋升前暂存分支，已合入上述 PR 并通过全部必需 CI 检查。{note}\n\n"

def _parse_git_raw_diff_z(raw_output: str) -> Optional[Dict[str, RawDiffEntry]]:
    if not raw_output:
        return {}
    tokens = raw_output.split("\x00")
    if tokens and tokens[-1] == "":
        tokens.pop()
    if len(tokens) % 2 != 0:
        return None
    entries: Dict[str, RawDiffEntry] = {}
    for idx in range(0, len(tokens), 2):
        m = _RAW_DIFF_HEADER_RE.match(tokens[idx])
        raw_p = tokens[idx + 1]
        if raw_p != raw_p.strip():
            return None
        norm_p = normalize_changed_path(raw_p)
        if m is None or not norm_p or norm_p in entries:
            return None
        entries[norm_p] = (m.group("src_mode"), m.group("dst_mode"), m.group("src_blob"), m.group("dst_blob"), m.group("status"))
    return entries

def normalize_repo_id(repo: Optional[str]) -> Optional[str]:
    if not isinstance(repo, str):
        return None
    raw = repo.strip()
    if raw.lower().endswith(".git"):
        raw = raw[:-4]
    raw = raw.strip("/").lower()
    return raw if (raw and ".." not in raw and _REPO_ID_RE.fullmatch(raw)) else None

def _remaining_timeout(
    default_timeout: float, deadline_monotonic: Optional[float],
    *, clock_fn: Callable[[], float] = time.monotonic, context: str = "git subprocess",
) -> float:
    if deadline_monotonic is None:
        return float(default_timeout)
    rem = deadline_monotonic - clock_fn()
    if rem <= 0.0:
        raise TimeoutError(f"deadline reached before {context}")
    return min(float(default_timeout), rem)

def _run_git_text(
    cmd: Sequence[str], repo_root: Path, *, timeout: float, deadline_monotonic: Optional[float],
    clock_fn: Callable[[], float], context: str,
) -> Optional[str]:
    eff_t = _remaining_timeout(timeout, deadline_monotonic, clock_fn=clock_fn, context=context)
    try:
        proc = subprocess.run(list(cmd), cwd=str(repo_root), capture_output=True, text=True, timeout=eff_t, check=False)
    except subprocess.TimeoutExpired as exc:
        if deadline_monotonic is not None:
            raise TimeoutError(f"deadline reached during {context}") from exc
        return None
    except TimeoutError:
        raise
    except (OSError, subprocess.SubprocessError, UnicodeDecodeError):
        return None
    return proc.stdout if proc.returncode == 0 else None

def _resolve_repo_id_from_git_remote(
    repo_root: Path, *, timeout: float = 10.0, deadline_monotonic: Optional[float] = None,
    clock_fn: Callable[[], float] = time.monotonic,
) -> Optional[str]:
    out = _run_git_text(
        ["git", "config", "--get", "remote.origin.url"], repo_root,
        timeout=timeout, deadline_monotonic=deadline_monotonic, clock_fn=clock_fn, context="git config remote.origin.url",
    )
    if out is None:
        return None
    m = _GIT_REMOTE_REPO_RE.match(out.strip())
    return normalize_repo_id(m.group("slug")) if m is not None else None

def collect_git_raw_diff_entries(
    repo_root: Path, base_sha: str, release_sha: str, *, timeout: float = 60.0,
    deadline_monotonic: Optional[float] = None, clock_fn: Callable[[], float] = time.monotonic,
) -> Optional[Dict[str, RawDiffEntry]]:
    b, r = str(base_sha or "").strip().lower(), str(release_sha or "").strip().lower()
    if not (_HEX40_RE.fullmatch(b) and _HEX40_RE.fullmatch(r)) or b == r:
        return None
    out = _run_git_text(
        ["git", "-c", "core.quotePath=false", "diff", "--raw", "--no-abbrev", "--no-renames",
         "--ignore-submodules=none", "--no-ext-diff", "-z", b, r],
        repo_root, timeout=timeout, deadline_monotonic=deadline_monotonic, clock_fn=clock_fn, context="git diff --raw",
    )
    return _parse_git_raw_diff_z(out) if out is not None else None

def _resolve_unique_merge_base(
    repo_root: Path, base_sha: str, head_sha: str, *, timeout: float = 30.0,
    deadline_monotonic: Optional[float] = None, clock_fn: Callable[[], float] = time.monotonic,
) -> Optional[str]:
    b, h = str(base_sha or "").strip().lower(), str(head_sha or "").strip().lower()
    if not (_HEX40_RE.fullmatch(b) and _HEX40_RE.fullmatch(h)) or b == h:
        return None
    out = _run_git_text(
        ["git", "merge-base", "--all", b, h], repo_root,
        timeout=timeout, deadline_monotonic=deadline_monotonic, clock_fn=clock_fn, context="git merge-base --all",
    )
    if out is None:
        return None
    bases = [ln.strip().lower() for ln in out.splitlines() if ln.strip()]
    return bases[0] if (len(bases) == 1 and _HEX40_RE.fullmatch(bases[0])) else None

def collect_pr_git_raw_diff_entries(
    repo_root: Path, base_sha: str, pr_head_sha: str, *, timeout: float = 60.0,
    deadline_monotonic: Optional[float] = None, clock_fn: Callable[[], float] = time.monotonic,
) -> Optional[Dict[str, RawDiffEntry]]:
    mb = _resolve_unique_merge_base(repo_root, base_sha, pr_head_sha, timeout=min(timeout, 30.0), deadline_monotonic=deadline_monotonic, clock_fn=clock_fn)
    if mb is None:
        return None
    return collect_git_raw_diff_entries(repo_root, mb, pr_head_sha, timeout=timeout, deadline_monotonic=deadline_monotonic, clock_fn=clock_fn)

def _git_commit_exists(repo_root: Path, commit_sha: str, *, timeout: float = 10.0) -> bool:
    try:
        return subprocess.run(["git", "cat-file", "-e", f"{commit_sha}^{{commit}}"], cwd=str(repo_root), capture_output=True, text=True, timeout=timeout, check=False).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False

def _build_git_fetch_env() -> Dict[str, str]:
    try:
        from release_train_github import build_github_git_env
        env = dict(build_github_git_env())
    except Exception:
        env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env

def _ensure_pr_commit_available(repo_root: Path, pr_num: int, head_sha: str, *, timeout: float = 30.0) -> bool:
    if _git_commit_exists(repo_root, head_sha):
        return True
    try:
        proc = subprocess.run(["git", "fetch", "--no-tags", "origin", f"refs/pull/{pr_num}/head"], cwd=str(repo_root), env=_build_git_fetch_env(), capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0 and _git_commit_exists(repo_root, head_sha)

def _resolve_non_chief_owner_spec(owner_id: str, config: Mapping[str, Any]) -> Optional[Tuple[str, Mapping[str, Any]]]:
    oid = str(owner_id or "").strip().upper()
    chief = str(config.get("chief_owner", "A")).strip().upper()
    owners = config.get("owners")
    if not isinstance(owners, Mapping) or oid not in owners or oid == chief:
        return None
    spec = owners[oid]
    return (oid, spec) if (isinstance(spec, Mapping) and not bool(spec.get("is_chief_owner"))) else None

def _changed_files_match_diff(changed_files: Sequence[str], entries_by_path: Mapping[str, RawDiffEntry]) -> bool:
    seen: set[str] = set()
    for raw in changed_files:
        if raw != raw.strip():
            return False
        norm = normalize_changed_path(raw)
        if not norm or norm in seen:
            return False
        seen.add(norm)
    return seen == set(entries_by_path)

def extract_owner_scoped_diff_entries(
    owner_id: str, config: Mapping[str, Any], entries_by_path: Mapping[str, RawDiffEntry],
) -> Optional[Dict[str, RawDiffEntry]]:
    res = _resolve_non_chief_owner_spec(owner_id, config)
    if res is None:
        return None
    oid, _ = res
    matched, _ = map_changed_paths_to_owners(sorted(entries_by_path), config)
    return {p: entries_by_path[p] for p in sorted(matched.get(oid, ()))}

def slice_owner_scope_diff_entries(
    owner_id: str, config: Mapping[str, Any], *, repo: str, base_sha: str,
    entries_by_path: Mapping[str, RawDiffEntry],
) -> Optional[Tuple[Optional[str], frozenset[str]]]:
    res = _resolve_non_chief_owner_spec(owner_id, config)
    if res is None:
        return None
    oid, spec = res
    b_sha, norm_repo = str(base_sha or "").strip().lower(), normalize_repo_id(repo)
    if not _HEX40_RE.fullmatch(b_sha) or norm_repo is None:
        return None
    matched, _ = map_changed_paths_to_owners(sorted(entries_by_path), config)
    scoped = sorted(matched.get(oid, ()))
    if not scoped:
        return None, frozenset()
    records = [[p, *entries_by_path[p]] for p in scoped]
    try:
        payload = json.dumps(
            {"v": 3, "repo": norm_repo, "owner": oid, "owner_spec": dict(spec), "base_sha": b_sha, "files": records},
            separators=(",", ":"), sort_keys=True, ensure_ascii=True,
        )
    except (TypeError, ValueError):
        return None
    return hashlib.sha256(payload.encode("utf-8")).hexdigest(), frozenset(scoped)

def compute_pr_owner_scope_fingerprint(
    repo_root: Path, owner_id: str, base_sha: str, pr_head_sha: str, *,
    config: Optional[Mapping[str, Any]] = None, repo: Optional[str] = None,
    raw_diff_entries: Optional[Mapping[str, RawDiffEntry]] = None,
    deadline_monotonic: Optional[float] = None, clock_fn: Callable[[], float] = time.monotonic,
) -> Optional[Tuple[Optional[str], frozenset[str]]]:
    b_sha, h_sha = str(base_sha or "").strip().lower(), str(pr_head_sha or "").strip().lower()
    if not (_HEX40_RE.fullmatch(b_sha) and _HEX40_RE.fullmatch(h_sha)) or b_sha == h_sha:
        return None
    root = Path(repo_root)
    if config is not None:
        eff_cfg: Optional[Mapping[str, Any]] = config
    else:
        try:
            eff_cfg = load_release_owners_from_git(root, b_sha)
        except Exception:
            eff_cfg = None
    if not isinstance(eff_cfg, Mapping) or _resolve_non_chief_owner_spec(owner_id, eff_cfg) is None:
        return None
    norm_repo = normalize_repo_id(repo) if repo is not None else _resolve_repo_id_from_git_remote(root, deadline_monotonic=deadline_monotonic, clock_fn=clock_fn)
    if norm_repo is None:
        return None
    entries = raw_diff_entries if raw_diff_entries is not None else collect_pr_git_raw_diff_entries(root, b_sha, h_sha, deadline_monotonic=deadline_monotonic, clock_fn=clock_fn)
    return slice_owner_scope_diff_entries(owner_id, eff_cfg, repo=norm_repo, base_sha=b_sha, entries_by_path=entries) if entries is not None else None

def compute_owner_domain_scope_fingerprint(
    repo_root: Path, owner_id: str, config: Mapping[str, Any], *, base_sha: str, release_sha: str,
    changed_files: Optional[Sequence[str]] = None, repo: Optional[str] = None,
    raw_diff_entries: Optional[Mapping[str, RawDiffEntry]] = None,
    deadline_monotonic: Optional[float] = None, clock_fn: Callable[[], float] = time.monotonic,
) -> Optional[str]:
    if _resolve_non_chief_owner_spec(owner_id, config) is None:
        return None
    b_sha, r_sha = str(base_sha or "").strip().lower(), str(release_sha or "").strip().lower()
    if not (_HEX40_RE.fullmatch(b_sha) and _HEX40_RE.fullmatch(r_sha)) or b_sha == r_sha:
        return None
    norm_repo = normalize_repo_id(repo) if repo is not None else _resolve_repo_id_from_git_remote(repo_root, deadline_monotonic=deadline_monotonic, clock_fn=clock_fn)
    if norm_repo is None:
        return None
    entries = raw_diff_entries if raw_diff_entries is not None else collect_git_raw_diff_entries(repo_root, b_sha, r_sha, deadline_monotonic=deadline_monotonic, clock_fn=clock_fn)
    if entries is None or (changed_files is not None and not _changed_files_match_diff(changed_files, entries)):
        return None
    sliced = slice_owner_scope_diff_entries(owner_id, config, repo=norm_repo, base_sha=b_sha, entries_by_path=entries)
    return sliced[0] if sliced is not None else None

def normalize_pr_head_shas(
    pr_head_shas: Mapping[int, str], *, base_sha: str, expected_pr_numbers: Optional[Sequence[int]] = None,
) -> Optional[List[Tuple[int, str]]]:
    b_sha = str(base_sha or "").strip().lower()
    if not _HEX40_RE.fullmatch(b_sha) or not isinstance(pr_head_shas, Mapping) or not pr_head_shas:
        return None
    normalized: Dict[int, str] = {}
    for raw_n, raw_s in pr_head_shas.items():
        if isinstance(raw_n, bool) or not isinstance(raw_n, int) or raw_n <= 0:
            return None
        h = str(raw_s or "").strip().lower()
        if not _HEX40_RE.fullmatch(h) or h == b_sha:
            return None
        normalized[raw_n] = h
    if expected_pr_numbers is not None:
        targets: List[int] = []
        for raw_e in expected_pr_numbers:
            if isinstance(raw_e, bool) or not isinstance(raw_e, int) or raw_e <= 0 or raw_e not in normalized:
                return None
            targets.append(raw_e)
        return [(n, normalized[n]) for n in sorted(set(targets))] if targets else None
    return sorted(normalized.items())

def collect_disjoint_pr_owner_scopes(
    repo_root: Path, *, owner_id: str, owners_cfg: Mapping[str, Any], base_sha: str, release_sha: str,
    pr_head_shas: Mapping[int, str], expected_pr_numbers: Optional[Sequence[int]] = None,
    repo: Optional[str] = None, batch_raw_diff_entries: Optional[Mapping[str, RawDiffEntry]] = None,
    pr_raw_diff_cache: Optional[Dict[str, Optional[Dict[str, RawDiffEntry]]]] = None,
) -> Optional[List[Tuple[int, str, str]]]:
    if _resolve_non_chief_owner_spec(owner_id, owners_cfg) is None:
        return None
    b_sha, r_sha = str(base_sha or "").strip().lower(), str(release_sha or "").strip().lower()
    root = Path(repo_root)
    if not (_HEX40_RE.fullmatch(b_sha) and _HEX40_RE.fullmatch(r_sha)) or b_sha == r_sha or not root.is_dir():
        return None
    pr_items = normalize_pr_head_shas(pr_head_shas, base_sha=b_sha, expected_pr_numbers=expected_pr_numbers)
    if pr_items is None:
        return None
    batch_entries = batch_raw_diff_entries if batch_raw_diff_entries is not None else collect_git_raw_diff_entries(root, b_sha, r_sha)
    if batch_entries is None:
        return None
    batch_owner = extract_owner_scoped_diff_entries(owner_id, owners_cfg, batch_entries)
    if not batch_owner:
        return None
    fp_repo = normalize_repo_id(repo) if repo is not None else _resolve_repo_id_from_git_remote(root)
    if fp_repo is None:
        return None
    seen_paths: set[str] = set()
    union_entries: Dict[str, RawDiffEntry] = {}
    impacted: List[Tuple[int, str, str]] = []
    for pr_num, h_sha in pr_items:
        ck = f"{b_sha}:{h_sha}"
        if pr_raw_diff_cache is not None and ck in pr_raw_diff_cache:
            pr_entries = pr_raw_diff_cache[ck]
        else:
            pr_entries = collect_pr_git_raw_diff_entries(root, b_sha, h_sha) if _ensure_pr_commit_available(root, pr_num, h_sha) else None
            if pr_raw_diff_cache is not None:
                pr_raw_diff_cache[ck] = pr_entries
        if pr_entries is None:
            return None
        sliced = slice_owner_scope_diff_entries(owner_id, owners_cfg, repo=fp_repo, base_sha=b_sha, entries_by_path=pr_entries)
        if sliced is None:
            return None
        pr_fp, pr_paths = sliced
        if not pr_paths:
            continue
        if pr_fp is None or (seen_paths & pr_paths):
            return None
        seen_paths.update(pr_paths)
        for rp in pr_paths:
            union_entries[rp] = pr_entries[rp]
        impacted.append((pr_num, h_sha, pr_fp))
    return impacted if (impacted and union_entries == batch_owner) else None

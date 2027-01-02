"""Pluggable Fail-Closed strict document-approval policy for multi-repo release train (Issue #570).

Keeps repository-specific normative document paths, frontmatter filters, and closed
approval-metadata whitelists strictly inside each repository's ``repo_profile``
(default disabled for all repos without a ``doc_approval`` block).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import AbstractSet, Any, Callable, Mapping, Sequence

try:
    import yaml  # type: ignore[import-untyped]
except Exception:  # pragma: no cover - fail closed when PyYAML is absent
    yaml = None  # type: ignore[assignment]


class StrictDocApprovalConfigError(ValueError):
    """Raised when a repo_profile ``doc_approval`` block fails Fail-Closed validation."""


@dataclass(frozen=True)
class StrictDocApprovalPolicy:
    enabled: bool
    path_prefixes: tuple[str, ...]
    exclude_prefixes: tuple[str, ...]
    required_frontmatter: tuple[tuple[str, str], ...]
    allowed_approval_frontmatter_paths: frozenset[str]
    disable_auto_bypass: bool = True
    disable_dev_review_evidence: bool = True
    disable_receipt_reuse: bool = True


@dataclass(frozen=True)
class StrictDocApprovalGuards:
    active: bool
    allow_auto_bypass: bool
    allow_dev_review_evidence: bool
    allow_receipt_reuse: bool


_ALLOWED_KEYS = frozenset(
    {
        "enabled",
        "path_prefixes",
        "exclude_prefixes",
        "required_frontmatter",
        "allowed_approval_frontmatter_paths",
        "disable_auto_bypass",
        "disable_dev_review_evidence",
        "disable_receipt_reuse",
    }
)


def parse_strict_doc_approval_policy(raw: Any, ctx: str) -> StrictDocApprovalPolicy | None:
    """Parse and Fail-Closed validate optional ``doc_approval`` repo_profile block."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise StrictDocApprovalConfigError(f"{ctx}: expected object")
    extra = sorted(set(raw) - _ALLOWED_KEYS)
    if extra:
        raise StrictDocApprovalConfigError(f"{ctx}: unknown properties: {', '.join(extra)}")

    enabled = raw.get("enabled")
    if not isinstance(enabled, bool):
        raise StrictDocApprovalConfigError(f"{ctx}.enabled: expected boolean")

    def _str_tuple(val: Any, name: str, min_len: int = 0) -> tuple[str, ...]:
        if not isinstance(val, list) or len(val) < min_len:
            raise StrictDocApprovalConfigError(f"{ctx}.{name}: expected array (min {min_len})")
        out: list[str] = []
        for idx, item in enumerate(val):
            if not isinstance(item, str) or not item.strip():
                raise StrictDocApprovalConfigError(f"{ctx}.{name}[{idx}]: expected non-empty string")
            out.append(item.strip())
        return tuple(out)

    path_prefixes = _str_tuple(raw.get("path_prefixes", []), "path_prefixes", 1 if enabled else 0)
    exclude_prefixes = _str_tuple(raw.get("exclude_prefixes", []), "exclude_prefixes", 0)
    allowed_fm = frozenset(
        _str_tuple(
            raw.get("allowed_approval_frontmatter_paths", []),
            "allowed_approval_frontmatter_paths",
            1 if enabled else 0,
        )
    )

    req_fm_raw = raw.get("required_frontmatter", {})
    if not isinstance(req_fm_raw, dict) or (enabled and not req_fm_raw):
        raise StrictDocApprovalConfigError(f"{ctx}.required_frontmatter: expected non-empty object")
    req_fm: list[tuple[str, str]] = []
    for k, v in sorted(req_fm_raw.items()):
        if not isinstance(k, str) or not k.strip() or not isinstance(v, str) or not v.strip():
            raise StrictDocApprovalConfigError(f"{ctx}.required_frontmatter: keys and values must be non-empty strings")
        req_fm.append((k.strip(), v.strip()))

    def _flag(name: str) -> bool:
        val = raw.get(name, True)
        if not isinstance(val, bool):
            raise StrictDocApprovalConfigError(f"{ctx}.{name}: expected boolean")
        return val

    return StrictDocApprovalPolicy(
        enabled=enabled,
        path_prefixes=path_prefixes,
        exclude_prefixes=exclude_prefixes,
        required_frontmatter=tuple(req_fm),
        allowed_approval_frontmatter_paths=allowed_fm,
        disable_auto_bypass=_flag("disable_auto_bypass"),
        disable_dev_review_evidence=_flag("disable_dev_review_evidence"),
        disable_receipt_reuse=_flag("disable_receipt_reuse"),
    )


def _split_frontmatter_and_body_bytes(raw: bytes) -> tuple[bytes, bytes]:
    if raw.startswith(b"---\n"):
        delim_len, nl = 4, b"\n"
    elif raw.startswith(b"---\r\n"):
        delim_len, nl = 5, b"\r\n"
    else:
        raise ValueError("missing leading YAML frontmatter delimiter '---'")
    search_from = delim_len
    while True:
        idx = raw.find(b"---", search_from)
        if idx < 0:
            raise ValueError("unterminated YAML frontmatter block")
        at_line_start = idx == delim_len or raw[idx - 1 : idx] == b"\n"
        after_idx = idx + 3
        end_ok = (
            after_idx == len(raw)
            or raw[after_idx : after_idx + 1] == b"\n"
            or raw[after_idx : after_idx + 2] == b"\r\n"
        )
        if at_line_start and end_ok:
            fm_bytes = raw[delim_len:idx]
            if raw[after_idx : after_idx + 2] == b"\r\n":
                return fm_bytes, raw[after_idx + 2 :]
            if raw[after_idx : after_idx + 1] == b"\n":
                return fm_bytes, raw[after_idx + 1 :]
            return fm_bytes, b""
        search_from = idx + len(nl)


def _flatten_yaml_leaves(obj: Any, prefix: str = "") -> dict[str, Any]:
    leaves: dict[str, Any] = {}
    if isinstance(obj, dict):
        if not obj and prefix:
            leaves[prefix] = {}
            return leaves
        for k, v in obj.items():
            full = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, dict):
                leaves.update(_flatten_yaml_leaves(v, full))
            else:
                leaves[full] = v
    elif prefix:
        leaves[prefix] = obj
    return leaves


def is_strict_doc_approval_pr(
    policy: StrictDocApprovalPolicy | None,
    changed_paths: Sequence[str],
    file_bytes_fn: Callable[[str], bytes | None],
) -> bool:
    """Return True iff policy is enabled and >=1 changed file matches path + frontmatter filters."""
    if policy is None or not policy.enabled:
        return False
    if yaml is None:
        raise RuntimeError("PyYAML is required for strict doc_approval evaluation")

    for rel in changed_paths:
        norm = rel.lstrip("./")
        if any(norm.startswith(ex) for ex in policy.exclude_prefixes):
            continue
        if not any(norm.startswith(pref) for pref in policy.path_prefixes):
            continue
        raw = file_bytes_fn(norm)
        if raw is None:
            continue
        try:
            fm_bytes, _ = _split_frontmatter_and_body_bytes(raw)
            parsed = yaml.safe_load(fm_bytes.decode("utf-8"))
        except Exception:
            continue
        if not isinstance(parsed, dict):
            continue
        leaves = _flatten_yaml_leaves(parsed)
        if all(str(leaves.get(k, "")).strip() == expected for k, expected in policy.required_frontmatter):
            return True
    return False


def resolve_strict_doc_approval_guards(
    policy: StrictDocApprovalPolicy | None,
    *,
    is_doc_approval_pr: bool,
    base_allow_auto_bypass: bool = True,
    base_allow_dev_review_evidence: bool = True,
    base_allow_receipt_reuse: bool = True,
) -> StrictDocApprovalGuards:
    """Disable shortcut bypasses when strict doc-approval is active for a PR."""
    if policy is None or not policy.enabled or not is_doc_approval_pr:
        return StrictDocApprovalGuards(
            active=False,
            allow_auto_bypass=base_allow_auto_bypass,
            allow_dev_review_evidence=base_allow_dev_review_evidence,
            allow_receipt_reuse=base_allow_receipt_reuse,
        )
    return StrictDocApprovalGuards(
        active=True,
        allow_auto_bypass=False if policy.disable_auto_bypass else base_allow_auto_bypass,
        allow_dev_review_evidence=False if policy.disable_dev_review_evidence else base_allow_dev_review_evidence,
        allow_receipt_reuse=False if policy.disable_receipt_reuse else base_allow_receipt_reuse,
    )


def verify_approval_frontmatter_whitelist(
    before_bytes: bytes,
    after_bytes: bytes,
    allowed_paths: AbstractSet[str],
) -> list[str]:
    """Fail-Closed check: identical body bytes + only closed whitelisted frontmatter paths changed."""
    if yaml is None:
        return ["PyYAML is required for frontmatter whitelist verification"]
    if not allowed_paths:
        return ["allowed_approval_frontmatter_paths must be non-empty (fail-closed)"]
    try:
        before_fm_raw, before_body = _split_frontmatter_and_body_bytes(before_bytes)
        after_fm_raw, after_body = _split_frontmatter_and_body_bytes(after_bytes)
    except ValueError as exc:
        return [f"frontmatter boundary error: {exc}"]

    errors: list[str] = []
    if before_body != after_body:
        errors.append("markdown body bytes differ between Owner-approved commit and signed commit")

    try:
        before_meta = yaml.safe_load(before_fm_raw.decode("utf-8"))
        after_meta = yaml.safe_load(after_fm_raw.decode("utf-8"))
    except Exception as exc:
        errors.append(f"YAML frontmatter parse error: {exc}")
        return errors

    if not isinstance(before_meta, dict) or not isinstance(after_meta, dict):
        errors.append("YAML frontmatter root must be a mapping")
        return errors

    before_leaves = _flatten_yaml_leaves(before_meta)
    after_leaves = _flatten_yaml_leaves(after_meta)
    for path in sorted(set(before_leaves) | set(after_leaves)):
        if before_leaves.get(path, object()) != after_leaves.get(path, object()):
            if path not in allowed_paths:
                errors.append(f"non-whitelisted frontmatter path mutated: {path!r}")
    return errors

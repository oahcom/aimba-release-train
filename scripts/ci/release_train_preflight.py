#!/usr/bin/env python3
"""Preflight checks, /tmp threshold, hygiene cleanup, and CI contract guard."""
from __future__ import annotations

import argparse, contextlib, fcntl, importlib, json, math, os, re, shutil, sys, tempfile, time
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

class PreflightContractError(RuntimeError):
    pass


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
    rp = _load_ci("repo_profile")
    profiles = rp.load_all_repo_profiles(root / "scripts" / "ci" / "config" / "repo-profiles")
    if not profiles:
        raise PreflightContractError("CI contract: empty repo profiles directory")
    amba_prof = next((p for p in profiles if p.repo.lower() == "oahcom/aimemorybrainarchitecture"), None)
    req = list(rts.load_required_checks(root, profile=amba_prof, default_branch=(amba_prof.default_branch if amba_prof else "main")))
    if not req:
        raise PreflightContractError("CI contract: empty required checks")
    for attr in ("_verify_baseline_digest", "_resolve_baseline_digest_path", "run_startup_preflight"):
        if not hasattr(rt, attr):
            raise PreflightContractError(f"CI contract: missing {attr!r}")
    return {
        "ok": True, "baseline_digest_path": disp.DEFAULT_BASELINE_DIGEST_PATH,
        "lock_file": rtl.DEFAULT_LOCK_FILE, "session_db": rte.DEFAULT_SESSION_DB,
        "required_checks_count": len(req), "repo_profiles_count": len(profiles),
    }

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

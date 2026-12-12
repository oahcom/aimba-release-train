"""Regression tests for direct-script execution (no PYTHONPATH / non-repo CWD).

Prevents P0 runtime crashes like `ModuleNotFoundError: No module named 'scripts'`
when systemd/cron invokes `scripts/ci/release_train.py` directly without the
repository root on `sys.path`.
"""
from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

CI_DIR = Path(__file__).resolve().parent


def _is_guarded_by_import_error(node: ast.AST, parents: dict[ast.AST, ast.AST]) -> bool:
    cur = parents.get(node)
    while cur is not None:
        if isinstance(cur, ast.Try):
            for handler in cur.handlers:
                if handler.type is None:
                    return True
                names: list[str] = []
                if isinstance(handler.type, ast.Name):
                    names.append(handler.type.id)
                elif isinstance(handler.type, ast.Tuple):
                    for elt in handler.type.elts:
                        if isinstance(elt, ast.Name):
                            names.append(elt.id)
                if "ImportError" in names or "ModuleNotFoundError" in names:
                    return True
        cur = parents.get(cur)
    return False


def test_no_unguarded_scripts_package_imports_in_production_ci_modules() -> None:
    """Every non-test module in scripts/ci/ must survive direct-script execution without repo root on sys.path."""
    offenders: list[str] = []
    for path in sorted(CI_DIR.glob("*.py")):
        if path.name.startswith("test_") or path.name == "__init__.py":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        parents: dict[ast.AST, ast.AST] = {}
        for parent in ast.walk(tree):
            for child in ast.iter_child_nodes(parent):
                parents[child] = parent
        for node in ast.walk(tree):
            target: str | None = None
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "scripts" or alias.name.startswith("scripts."):
                        target = alias.name
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                if mod == "scripts" or mod.startswith("scripts."):
                    target = mod
            if target is not None and not _is_guarded_by_import_error(node, parents):
                offenders.append(f"{path.name}:{node.lineno} imports {target!r} without ImportError fallback")
    assert offenders == [], "Unguarded scripts.* imports break direct-script execution:\n" + "\n".join(offenders)


def test_release_train_direct_cli_help_without_pythonpath(tmp_path: Path) -> None:
    """Direct `python3 -I scripts/ci/release_train.py --help` from unrelated CWD succeeds without PYTHONPATH."""
    script_path = CI_DIR / "release_train.py"
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    proc = subprocess.run(
        [sys.executable, "-I", str(script_path), "--help"],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr}"
    assert "--repo" in proc.stdout


@pytest.mark.parametrize(
    ("exc_expr", "expected_error_type", "expected_blocker_kind"),
    [
        ("rt.CIQueueTimeoutError('timeout after 2700s')", "CIQueueTimeoutError", "ci_timeout"),
        (
            "rt.IntegrationAuditBlockedError([{'commit': {'sha': 'deadbeef'}}], message='unverified commit')",
            None,
            "audit_blocked",
        ),
        (
            "rt.RateLimitExceededError('rate limit', resource='core', remaining=0, reset_epoch=9999999999, wait_seconds=120)",
            "RateLimitExceededError",
            "rate_limit",
        ),
    ],
)
def test_release_train_main_exception_paths_without_pythonpath(
    tmp_path: Path,
    exc_expr: str,
    expected_error_type: str | None,
    expected_blocker_kind: str,
) -> None:
    """Running release_train.py directly from an unrelated CWD without PYTHONPATH must never raise ModuleNotFoundError."""
    script_path = CI_DIR / "release_train.py"
    runner = f"""
import importlib.util, sys
repo_root = {str(CI_DIR.parent.parent)!r}
assert repo_root not in sys.path, sys.path
spec = importlib.util.spec_from_file_location("release_train", {str(script_path)!r})
rt = importlib.util.module_from_spec(spec)
sys.modules["release_train"] = rt
spec.loader.exec_module(rt)
assert "scripts" not in sys.modules
assert sys.modules["release_train_turbo"] is sys.modules["scripts.ci.release_train_turbo"]
rt.check_github_rate_limit_budget = lambda *_a, **_kw: None
def _boom(*_a, **_kw):
    raise {exc_expr}
rt.run_release_train = _boom
rc = rt.main(["--repo", "oahcom/AiMemoryBrainArchitecture", "--allow-missing-review-evidence"])
sys.exit(rc)
"""
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    proc = subprocess.run(
        [sys.executable, "-I", "-c", runner],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert "ModuleNotFoundError" not in proc.stderr, proc.stderr
    assert proc.returncode == 2, f"rc={proc.returncode}, stderr={proc.stderr}, stdout={proc.stdout}"
    payload = json.loads(proc.stdout)
    assert payload["status"] == "blocked"
    assert payload["blocked"] is True
    assert payload["promoted"] is False
    assert payload["blocker_kind"] == expected_blocker_kind
    assert isinstance(payload["retry_class"], str) and payload["retry_class"]
    assert isinstance(payload["retry_after_seconds"], int)
    if expected_error_type is not None:
        assert payload["error_type"] == expected_error_type

"""Real-subprocess SIGTERM reaping and restart-resume tests for main-sync compliance (#485)."""

from __future__ import annotations

import fcntl
import json
import os
import signal
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path

_CI_DIR = Path(__file__).resolve().parent
if str(_CI_DIR) not in sys.path:
    sys.path.insert(0, str(_CI_DIR))

from _sigterm_subprocess_test_helpers import (  # noqa: E402
    assert_pid_dead,
    pgid_living_pids,
    wait_for_json,
    wait_until,
)


def _git(cwd: Path, *args: str) -> str:
    env = {
        **os.environ,
        "LC_ALL": "C",
        "GIT_AUTHOR_NAME": "Test Bot",
        "GIT_AUTHOR_EMAIL": "test-bot@oahcom.local",
        "GIT_COMMITTER_NAME": "Test Bot",
        "GIT_COMMITTER_EMAIL": "test-bot@oahcom.local",
    }
    proc = subprocess.run(
        ["git", *args], cwd=cwd, env=env, text=True, capture_output=True, check=True, timeout=30
    )
    return proc.stdout.strip()


def _install_blocking_pre_receive_hook(bare: Path, marker_path: Path) -> Path:
    hooks_dir = bare / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    _git(bare, "config", "core.hooksPath", str(hooks_dir))
    hook = hooks_dir / "pre-receive"
    hook.write_text(
        textwrap.dedent(
            f"""\
            #!{sys.executable}
            import json, os, subprocess, time
            from pathlib import Path
            grand = subprocess.Popen(["sleep", "30"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            payload = {{
                "hook_pid": os.getpid(),
                "grandchild_pid": grand.pid,
                "pgid": os.getpgrp(),
            }}
            tmp = Path({str(marker_path)!r} + ".tmp")
            tmp.write_text(json.dumps(payload), encoding="utf-8")
            os.replace(tmp, {str(marker_path)!r})
            try:
                grand.wait(timeout=30)
            finally:
                if grand.poll() is None:
                    grand.kill()
            """
        ),
        encoding="utf-8",
    )
    hook.chmod(hook.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return hook


def _assert_lock_released(lock_path: Path) -> None:
    if not lock_path.exists():
        return
    with lock_path.open("a+") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def _worker_script(
    *,
    repo_dir: Path,
    result_path: Path,
    open_pr_json: dict[str, object] | None,
    pr_number: int,
) -> str:
    return textwrap.dedent(
        f"""\
        import json, os, signal, subprocess, sys
        from pathlib import Path

        sys.path.insert(0, {str(_CI_DIR.parent.parent)!r})
        sys.path.insert(0, {str(_CI_DIR)!r})
        import release_train_main_sync as msync

        def _on_sigterm(signum, _frame):
            raise SystemExit(128 + signum)

        signal.signal(signal.SIGTERM, _on_sigterm)

        open_pr = {json.dumps(open_pr_json)!r}
        open_pr_obj = json.loads(open_pr)

        def _fake_gh(args, **_kw):
            if args[:3] == ["gh", "pr", "create"]:
                return subprocess.CompletedProcess(
                    args, 0, "https://github.com/oahcom/AiMemoryBrainArchitecture/pull/{pr_number}\\n", ""
                )
            return subprocess.CompletedProcess(args, 0, "", "")

        res = msync.sync_main_to_active_release(
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_dir=Path({str(repo_dir)!r}),
            active_release_branch="release/2026-12-26",
            required_checks=("PR Gate",),
            trusted_logins=("oahcom",),
            find_open_sync_pr_fn=lambda *_a, **_k: open_pr_obj,
            gh_run_fn=_fake_gh,
            merge_sync_pr_fn=lambda *_a, **_k: None,
        )
        Path({str(result_path)!r}).write_text(
            json.dumps({{
                "action": res.action,
                "pr_number": res.pr_number,
                "sync_branch": res.sync_branch,
                "detail": res.detail,
            }}),
            encoding="utf-8",
        )
        """
    )


class TestMainSyncComplianceSigtermResume(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="test-msync-sigterm-")
        self.root = Path(self._tmp.name)
        self.bare = self.root / "remote.git"
        self.work = self.root / "work"
        _git(self.root, "init", "--bare", str(self.bare))
        _git(self.root, "clone", str(self.bare), str(self.work))
        _git(self.work, "checkout", "-b", "main")
        (self.work / "README.md").write_text("init\n", encoding="utf-8")
        _git(self.work, "add", "README.md")
        _git(self.work, "commit", "-m", "chore: init")
        _git(self.work, "push", "-u", "origin", "main")
        _git(self.work, "checkout", "-b", "release/2026-12-26")
        _git(self.work, "push", "-u", "origin", "release/2026-12-26")
        _git(self.work, "checkout", "main")
        _git(self.work, "commit", "--allow-empty", "-m", "chore: empty main advance")
        _git(self.work, "push", "origin", "main")
        self.main_sha = _git(self.work, "rev-parse", "origin/main")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_sigterm_then_resume(
        self,
        *,
        open_pr_json: dict[str, object] | None,
        pr_number: int,
        expected_action: str,
        max_repair_attempts: int = 2,
    ) -> dict[str, object]:
        marker = self.root / "hook-ready.json"
        hook = _install_blocking_pre_receive_hook(self.bare, marker)
        result_path = self.root / "result.json"
        worker_file = self.root / "worker.py"
        worker_file.write_text(
            _worker_script(
                repo_dir=self.work,
                result_path=result_path,
                open_pr_json=open_pr_json,
                pr_number=pr_number,
            ),
            encoding="utf-8",
        )
        env = {k: v for k, v in os.environ.items() if k.lower() not in ("http_proxy", "https_proxy")}
        env["TMPDIR"] = str(self.root)
        env["PYTHONUNBUFFERED"] = "1"
        env["GIT_AUTHOR_NAME"] = "Test Bot"
        env["GIT_AUTHOR_EMAIL"] = "test-bot@oahcom.local"
        env["GIT_COMMITTER_NAME"] = "Test Bot"
        env["GIT_COMMITTER_EMAIL"] = "test-bot@oahcom.local"
        env["AIMBA_SYNC_PR_COMPLIANCE_MAX_REPAIR_ATTEMPTS"] = str(max_repair_attempts)

        proc = subprocess.Popen(
            [sys.executable, str(worker_file)],
            cwd=str(self.root),
            env=env,
            start_new_session=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            deadline = time.monotonic() + 15.0
            info = None
            while time.monotonic() < deadline:
                if marker.is_file():
                    try:
                        info = json.loads(marker.read_text(encoding="utf-8"))
                        break
                    except (OSError, json.JSONDecodeError):
                        pass
                if proc.poll() is not None:
                    out_s, err_s = proc.communicate(timeout=2.0)
                    raise AssertionError(
                        f"worker exited prematurely before pre-receive hook (rc={proc.returncode})\n"
                        f"stdout={out_s!r}\nstderr={err_s!r}"
                    )
                time.sleep(0.05)
            if info is None:
                os.killpg(proc.pid, signal.SIGKILL)
                out_s, err_s = proc.communicate(timeout=5.0)
                raise AssertionError(
                    f"timed out waiting for pre-receive marker {marker}\n"
                    f"stdout={out_s!r}\nstderr={err_s!r}"
                )
            hook_pid = int(info["hook_pid"])
            grand_pid = int(info["grandchild_pid"])
            hook_pgid = int(info["pgid"])

            os.kill(proc.pid, signal.SIGTERM)
            rc = proc.wait(timeout=15.0)
            self.assertNotEqual(rc, 0)
            assert_pid_dead(proc.pid, timeout=8.0)
            assert_pid_dead(hook_pid, timeout=8.0)
            assert_pid_dead(grand_pid, timeout=8.0)
            self.assertTrue(
                wait_until(lambda: not pgid_living_pids(hook_pgid), timeout=8.0),
                f"leaked PIDs in pgid {hook_pgid}: {pgid_living_pids(hook_pgid)}",
            )
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=5.0)

        self.assertFalse(result_path.exists())
        leftover_wts = list(self.root.glob("aimba-main-sync-*"))
        self.assertEqual(leftover_wts, [], f"leaked temp worktrees: {leftover_wts}")
        _assert_lock_released(Path(f"{self.work}.lock"))

        # Remove blocking hook and restart fresh subprocess to verify clean idempotent resume.
        hook.unlink()
        resume = subprocess.run(
            [sys.executable, str(worker_file)],
            cwd=str(self.root),
            env=env,
            text=True,
            capture_output=True,
            timeout=30.0,
        )
        self.assertEqual(resume.returncode, 0, f"resume failed: {resume.stderr}")
        out = json.loads(result_path.read_text(encoding="utf-8"))
        self.assertEqual(out["action"], expected_action)
        self.assertEqual(out["pr_number"], pr_number)

        _git(self.work, "fetch", "origin")
        sync_ref = f"origin/{out['sync_branch']}"
        changed = _git(self.work, "diff", "--name-only", "origin/release/2026-12-26", sync_ref).splitlines()
        self.assertEqual(len(changed), 3)
        for p in changed:
            self.assertNotIn("\r", _git(self.work, "show", f"{sync_ref}:{p}"))
        return out

    def test_sigterm_during_zero_diff_compliance_push_reaps_grandchild_and_resumes_cleanly(self) -> None:
        self._run_sigterm_then_resume(open_pr_json=None, pr_number=4901, expected_action="pr_created")

    def test_sigterm_during_open_pr_compliance_repair_reaps_grandchild_and_resumes_cleanly(self) -> None:
        head_oid = "e" * 40
        broken_pr = {
            "number": 4902,
            "url": "https://github.com/oahcom/AiMemoryBrainArchitecture/pull/4902",
            "author": {"login": "oahcom"},
            "isCrossRepository": False,
            "headRefOid": head_oid,
            "commits": [
                {
                    "oid": head_oid,
                    "authors": [{"login": "oahcom"}],
                    "messageHeadline": "chore(release-train): sync main",
                    "messageBody": f"Synced-Main-SHA: {self.main_sha}",
                }
            ],
            "body": f"Synced-Main-SHA: {self.main_sha}",
            "labels": [{"name": "sync-main-to-release"}],
            "files": [],
            "statusCheckRollup": [{"name": "PR Gate", "status": "COMPLETED", "conclusion": "FAILURE"}],
        }
        self._run_sigterm_then_resume(open_pr_json=broken_pr, pr_number=4902, expected_action="pr_updated")
        ledger = Path(f"{self.work}.sync-compliance-repairs.json")
        self.assertTrue(ledger.is_file())
        parsed = json.loads(ledger.read_text(encoding="utf-8"))
        self.assertIsInstance(parsed, dict)
        self.assertEqual(list(self.root.glob("*.tmp")), [])

    def test_sigterm_during_open_pr_repair_with_max_attempts_1_does_not_burn_quota_before_push(self) -> None:
        head_oid = "d" * 40
        broken_pr = {
            "number": 4903,
            "url": "https://github.com/oahcom/AiMemoryBrainArchitecture/pull/4903",
            "author": {"login": "oahcom"},
            "isCrossRepository": False,
            "headRefOid": head_oid,
            "commits": [
                {
                    "oid": head_oid,
                    "authors": [{"login": "oahcom"}],
                    "messageHeadline": "chore(release-train): sync main",
                    "messageBody": f"Synced-Main-SHA: {self.main_sha}",
                }
            ],
            "body": f"Synced-Main-SHA: {self.main_sha}",
            "labels": [{"name": "sync-main-to-release"}],
            "files": [],
            "statusCheckRollup": [{"name": "PR Gate", "status": "COMPLETED", "conclusion": "FAILURE"}],
        }
        out = self._run_sigterm_then_resume(
            open_pr_json=broken_pr,
            pr_number=4903,
            expected_action="pr_updated",
            max_repair_attempts=1,
        )
        self.assertEqual(out["detail"], "compliance_commit_repaired")
        ledger = Path(f"{self.work}.sync-compliance-repairs.json")
        self.assertTrue(ledger.is_file())
        parsed = json.loads(ledger.read_text(encoding="utf-8"))
        key = f"oahcom/aimemorybrainarchitecture#4903@{self.main_sha.lower()}"
        self.assertEqual(parsed.get(key), 1)


if __name__ == "__main__":
    unittest.main()

"""Unit tests for Issue #63 Part 2: preflight, /tmp threshold, hygiene, and CI contract."""
from __future__ import annotations

import fcntl, io, os, tempfile, unittest
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from scripts.ci import chatgpt_eval_dispatch as disp, release_train as rt, release_train_preflight as pf


class _Resp:
    def __init__(self, status: int, body: str) -> None:
        self.status, self._b = status, body.encode("utf-8")

    def read(self) -> bytes: return self._b
    def __enter__(self) -> "_Resp": return self
    def __exit__(self, *_a) -> bool: return False


class TestPreflightAndHygieneContract(unittest.TestCase):
    def test_validate_required_env_vars(self) -> None:
        got = pf.validate_required_env_vars({"AIMBA_REQUIRED_ENV_VARS": "GH_TOKEN, AIMBA_OWNER_ACCOUNT", "GH_TOKEN": "t", "AIMBA_OWNER_ACCOUNT": "auto"}, required_vars=("GH_TOKEN",))
        self.assertEqual(got, ("AIMBA_OWNER_ACCOUNT", "GH_TOKEN"))
        for env, pat in (
            ({"AIMBA_REQUIRED_ENV_VARS": "GH_TOKEN"}, r"missing required env var.*GH_TOKEN"),
            ({"AIMBA_TMP_MIN_FREE_MB": "0"}, r"AIMBA_TMP_MIN_FREE_MB"),
            ({"AIMBA_SO_MCP_READYZ_URL": "ftp://x"}, r"AIMBA_SO_MCP_READYZ_URL"),
            ({"AIMBA_STAGING_HYGIENE_MODE": "bad"}, r"AIMBA_STAGING_HYGIENE_MODE"),
        ):
            with self.assertRaisesRegex(pf.PreflightContractError, pat):
                pf.validate_required_env_vars(env)

    def test_check_tmp_free_space(self) -> None:
        ok, low = (lambda _p: SimpleNamespace(free=1024 << 20)), (lambda _p: SimpleNamespace(free=128 << 20))
        self.assertEqual(pf.check_tmp_free_space("/tmp", min_free_mb=512, disk_usage_fn=ok), ("/tmp", 1024, 512))
        with self.assertRaisesRegex(pf.PreflightContractError, r"128 MiB < 512 MiB"):
            pf.check_tmp_free_space("/tmp", min_free_mb=512, disk_usage_fn=low)
        with self.assertRaisesRegex(pf.PreflightContractError, r"disk_usage failed"):
            pf.check_tmp_free_space("/missing", disk_usage_fn=mock.Mock(side_effect=OSError("enoent")))

    def test_check_so_mcp_readyz(self) -> None:
        seen: list[str] = []
        ok_open = lambda u, timeout=5.0: (seen.append(u), _Resp(200, '{"ready": true, "worker_ready": true}'))[1]
        self.assertTrue(pf.check_so_mcp_readyz("http://127.0.0.1:8787/readyz", opener=ok_open)["ready"])
        self.assertEqual(seen, ["http://127.0.0.1:8787/readyz?require_worker=1"])
        for opener, pat in (
            (lambda *_a, **_k: _Resp(503, "{}"), r"HTTP 503"),
            (lambda *_a, **_k: _Resp(200, "bad"), r"invalid JSON"),
            (lambda *_a, **_k: _Resp(200, '{"ready": false}'), r"ready=false"),
            (lambda *_a, **_k: _Resp(200, '{"worker_ready": false}'), r"worker_ready=false"),
            (lambda *_a, **_k: _Resp(200, '{"status": "degraded"}'), r"status=degraded"),
            (mock.Mock(side_effect=OSError("refused")), r"unreachable"),
        ):
            with self.assertRaisesRegex(pf.PreflightContractError, pat):
                pf.check_so_mcp_readyz("http://127.0.0.1:8787/readyz?require_worker=1", opener=opener)

    def test_run_startup_preflight(self) -> None:
        ok_u, ok_o = (lambda _p: SimpleNamespace(free=2048 << 20)), (lambda _u, timeout=5.0: _Resp(200, '{"ready": true}'))
        rep = pf.run_startup_preflight(
            {"AIMBA_SO_MCP_READYZ_URL": "http://127.0.0.1:8787/readyz", "AIMBA_TMP_MIN_FREE_MB": "256"},
            dry_run=False, chatgpt_eval_cmd="python3 disp.py", verify_baseline_fn=lambda *_a, **_k: 0,
            resolve_baseline_path_fn=lambda _e: Path("/var/lib/aimba/baseline_digest.md"), disk_usage_fn=ok_u, readyz_opener=ok_o,
        )
        self.assertTrue(rep.baseline_checked and rep.readyz_checked and rep.tmp_min_free_mb == 256)
        with self.assertRaisesRegex(RuntimeError, r"baseline_digest contract check failed \(exit_code=4"):
            pf.run_startup_preflight({}, dry_run=False, chatgpt_eval_cmd="python3 disp.py", verify_baseline_fn=lambda *_a, **_k: 4, disk_usage_fn=ok_u)
        self.assertFalse(pf.run_startup_preflight({}, dry_run=True, disk_usage_fn=mock.Mock(side_effect=AssertionError())).baseline_checked)

    def test_try_finally_lock_and_temp_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            f1 = os.open(str(root / "train.lock"), os.O_CREAT | os.O_RDWR, 0o600)
            f2 = os.open(str(root / "train.lock"), os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(f1, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(f2, fcntl.LOCK_EX | fcntl.LOCK_NB)
                pf.release_flock_safely(f1)
                fcntl.flock(f2, fcntl.LOCK_EX | fcntl.LOCK_NB)
                pf.release_flock_safely(f2)
            finally:
                os.close(f1); os.close(f2)
            ws_path = ""
            with self.assertRaises(RuntimeError):
                with pf.managed_temp_workspace(prefix="aimba-release-train-", base_dir=td) as ws:
                    ws_path = ws
                    (Path(ws) / "m.txt").write_text("x", encoding="utf-8")
                    raise RuntimeError("boom")
            self.assertFalse(Path(ws_path).exists())
            old_d, fresh_d, other_d = root / "aimba-release-train-old", root / "aimba-release-train-fresh", root / "other"
            for d in (old_d, fresh_d, other_d): d.mkdir()
            sym = root / "aimba-release-train-link"
            os.symlink(other_d, sym)
            os.utime(old_d, (1000.0, 1000.0)); os.utime(fresh_d, (99500.0, 99500.0))
            rep = pf.cleanup_stale_temp_dirs(root, max_age_seconds=3600.0, now=100000.0)
            self.assertEqual((rep.removed, rep.skipped), (("aimba-release-train-old",), ("aimba-release-train-fresh",)))
            self.assertFalse(old_d.exists()); self.assertTrue(fresh_d.exists() and other_d.exists() and sym.is_symlink())

    def test_stale_staging_branch_audit_and_prune(self) -> None:
        s1, s2, s3, s4 = "1" * 40, "2" * 40, "3" * 40, "4" * 40
        ls = "\n".join([f"{s1}\trefs/heads/release-staging/2026-12-08", f"{s2}\trefs/heads/release-staging/split-2026-12-09-abc", f"{s3}\trefs/heads/release-staging/2026-12-10", f"{s4}\trefs/heads/release/2026-12-08"])
        now = datetime(2026, 12, 10, 15, 0, tzinfo=pf.CST)
        gh_w = mock.Mock(); gh_w._git_remote.return_value = ls
        rw = pf.audit_and_clean_stale_staging_branches(gh_w, repo_dir="/tmp", active_staging_branches=("release-staging/2026-12-10",), now=now)
        self.assertEqual((rw.stale_branches, rw.deleted_branches), (("release-staging/2026-12-08", "release-staging/split-2026-12-09-abc"), ()))
        pushes: list[list[str]] = []
        gh_p = mock.Mock(); gh_p._git_remote.side_effect = lambda args, **_k: ls if args[0] == "ls-remote" else (pushes.append(args), "")[1]
        rp = pf.audit_and_clean_stale_staging_branches(gh_p, repo_dir="/tmp", active_staging_branches=("release-staging/2026-12-10",), delete_stale=True, now=now)
        self.assertEqual(rp.deleted_branches, ("release-staging/2026-12-08", "release-staging/split-2026-12-09-abc"))
        self.assertIn(f"--force-with-lease=refs/heads/release-staging/2026-12-08:{s1}", pushes[0])
        self.assertTrue(all("refs/heads/release/2026-12-08" not in " ".join(p) for p in pushes))

    def test_ci_contract_check(self) -> None:
        res = pf.run_ci_contract_check()
        self.assertTrue(res["ok"] and res["baseline_digest_path"] == "/var/lib/aimba/baseline_digest.md")
        with mock.patch("sys.stdout", new=io.StringIO()):
            self.assertEqual(pf.main(["--ci-contract-check"]), 0)
        with mock.patch.object(disp, "DEFAULT_BASELINE_DIGEST_PATH", "/var/lib/aimba/baseline_digest.json"):
            with self.assertRaisesRegex(pf.PreflightContractError, r"DEFAULT_BASELINE_DIGEST_PATH"):
                pf.run_ci_contract_check()
            with mock.patch("sys.stderr", new=io.StringIO()):
                self.assertEqual(pf.main(["--ci-contract-check"]), 1)
        self.assertTrue(hasattr(rt, "run_startup_preflight"))


if __name__ == "__main__":
    unittest.main()

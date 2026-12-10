"""Contract tests for Issue #63 Part 2: preflight, /tmp, hygiene & CI."""
from __future__ import annotations

import fcntl, io, os, tempfile, unittest
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from scripts.ci import chatgpt_eval_dispatch as disp, release_train as rt, release_train_preflight as pf

_U = "http://127.0.0.1:8787/readyz"
_R = lambda s, b: (lambda *_a, **_k: _Resp(s, b))
_DU = lambda mb: (lambda _p: SimpleNamespace(free=mb << 20))


class _Resp:
    def __init__(self, s: int, b: str) -> None: self.status, self._b = s, b.encode()
    def read(self, n: int = -1) -> bytes: return self._b if n < 0 else self._b[:n]
    def __enter__(self) -> "_Resp": return self
    def __exit__(self, *_a) -> bool: return False


class TestPreflightAndHygieneContract(unittest.TestCase):
    def _err(self, pat: str): return self.assertRaisesRegex(pf.PreflightContractError, pat)
    def _eq(self, a, b): self.assertEqual(a, b)
    def _ok(self, x): self.assertTrue(x)

    def test_env(self) -> None:
        self._eq(pf.validate_required_env_vars({"AIMBA_REQUIRED_ENV_VARS": "GH_TOKEN, AIMBA_OWNER_ACCOUNT", "GH_TOKEN": "t", "AIMBA_OWNER_ACCOUNT": "a"}, required_vars=("GH_TOKEN",)), ("AIMBA_OWNER_ACCOUNT", "GH_TOKEN"))
        for env, pat in [
            ({"AIMBA_REQUIRED_ENV_VARS": "GH_TOKEN"}, r"missing required.*GH_TOKEN"),
            ({"AIMBA_TMP_MIN_FREE_MB": "0"}, r"MIN_FREE_MB"),
            ({"AIMBA_STAGING_HYGIENE_MODE": "bad"}, r"HYGIENE_MODE"),
            *[({"AIMBA_SO_MCP_READYZ_TIMEOUT_SECONDS": v}, r"TIMEOUT") for v in ("inf", "-inf", "nan")],
            *[({"AIMBA_SO_MCP_READYZ_URL": u}, r"READYZ_URL") for u in ("ftp://x", "http://", "https:///r")],
        ]:
            with self._err(pat): pf.validate_required_env_vars(env)

    def test_tmp(self) -> None:
        self._eq(pf.check_tmp_free_space("/tmp", min_free_mb=512, disk_usage_fn=_DU(1024)), ("/tmp", 1024, 512))
        with self._err(r"128 MiB < 512 MiB"): pf.check_tmp_free_space("/tmp", min_free_mb=512, disk_usage_fn=_DU(128))
        with self._err(r"disk_usage failed"): pf.check_tmp_free_space("/x", disk_usage_fn=mock.Mock(side_effect=OSError("e")))

    def test_readyz(self) -> None:
        seen: list[str] = []
        ok_o = lambda u, timeout=5.0: (seen.append(u), _Resp(200, '{"ready":true,"worker_ready":true}'))[1]
        for raw, exp in ((_U, f"{_U}?require_worker=1"), (f"{_U}?require_worker=0", f"{_U}?require_worker=1"), (f"{_U}?k=v&require_worker=false", f"{_U}?k=v&require_worker=1")):
            seen.clear(); self._ok(pf.check_so_mcp_readyz(raw, opener=ok_o)["ready"]); self._eq(seen, [exp])
        for st in ("ok", "healthy", "ready"):
            self._eq(pf.check_so_mcp_readyz(_U, opener=_R(200, f'{{"status":"{st}"}}'))["status"], st)
        for u in ("ftp://x", "http://", "https:///r"):
            with self._err(r"invalid readyz URL"): pf.check_so_mcp_readyz(u, opener=ok_o)
        for t in (float("inf"), float("nan"), 0.0):
            with self._err(r"timeout_seconds"): pf.check_so_mcp_readyz(_U, timeout_seconds=t, opener=ok_o)
        for op, pat in (
            (_R(503, "{}"), r"HTTP 503"), (_R(200, ""), r"empty JSON"), (_R(200, "bad"), r"invalid JSON"),
            (_R(200, "{}"), r"empty or non-object"), (_R(200, '{"status":"starting"}'), r"status=starting"),
            (_R(200, '{"status":"degraded"}'), r"status=degraded"), (_R(200, '{"ready":false}'), r"ready=false"),
            (_R(200, '{"ready":"false"}'), r"ready='false'"), (_R(200, '{"ready":0}'), r"ready=0"),
            (_R(200, '{"worker_ready":false}'), r"worker_ready=false"), (_R(200, '{"foo":"bar"}'), r"no positive"),
            (mock.Mock(side_effect=OSError("e")), r"unreachable"),
        ):
            with self._err(pat): pf.check_so_mcp_readyz(f"{_U}?require_worker=1", opener=op)

    def test_preflight(self) -> None:
        rep = pf.run_startup_preflight(
            {"AIMBA_SO_MCP_READYZ_URL": _U, "AIMBA_TMP_MIN_FREE_MB": "256"}, chatgpt_eval_cmd="d.py",
            verify_baseline_fn=lambda *_a, **_k: 0, resolve_baseline_path_fn=lambda _e: Path(pf.EXPECTED_BASELINE_DIGEST_PATH),
            disk_usage_fn=_DU(2048), readyz_opener=_R(200, '{"ready":true}'),
        )
        self._ok(rep.baseline_checked and rep.readyz_checked and rep.tmp_min_free_mb == 256)
        with self.assertRaisesRegex(RuntimeError, r"exit_code=4"):
            pf.run_startup_preflight({}, chatgpt_eval_cmd="d.py", verify_baseline_fn=lambda *_a, **_k: 4, disk_usage_fn=_DU(2048))
        self.assertFalse(pf.run_startup_preflight({}, dry_run=True, disk_usage_fn=mock.Mock(side_effect=AssertionError())).baseline_checked)

    def test_lock_and_tmp_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            r, fl, ex, p = Path(td), fcntl.flock, fcntl.LOCK_EX | fcntl.LOCK_NB, "aimba-release-train-"
            f1, f2 = (os.open(str(r / "t.lock"), os.O_CREAT | os.O_RDWR, 0o600) for _ in range(2))
            try:
                fl(f1, ex)
                with self.assertRaises(BlockingIOError): fl(f2, ex)
                pf.release_flock_safely(f1); fl(f2, ex); pf.release_flock_safely(f2)
            finally: os.close(f1); os.close(f2)
            wp = ""
            with self.assertRaises(RuntimeError):
                with pf.managed_temp_workspace(prefix=p, base_dir=td) as ws:
                    wp = ws; (Path(ws) / "m").write_text("x"); raise RuntimeError("boom")
            self._ok(not Path(wp).exists())
            od, fd, xd = r / f"{p}old", r / f"{p}fresh", r / "other"
            for d in (od, fd, xd): d.mkdir()
            sym = r / f"{p}link"; os.symlink(xd, sym)
            os.utime(od, (1e3, 1e3)); os.utime(fd, (995e2, 995e2))
            rep = pf.cleanup_stale_temp_dirs(r, max_age_seconds=3600.0, now=1e5)
            self._eq((rep.removed, rep.skipped), ((f"{p}old",), (f"{p}fresh",)))
            self._ok(not od.exists() and fd.exists() and xd.exists() and sym.is_symlink())

    def test_staging_hygiene(self) -> None:
        p = "release-staging/"
        refs = (f"{p}2026-12-08", f"{p}split-2026-12-09-abc", f"{p}2026-12-10", "release/2026-12-08", f"{p}manual-verify", f"{p}2026-99-99")
        ls = "\n".join(f"{str(i) * 40}\trefs/heads/{b}" for i, b in enumerate(refs, 1))
        now, exp = datetime(2026, 12, 10, 15, 0, tzinfo=pf.CST), (f"{p}2026-12-08", f"{p}split-2026-12-09-abc")
        gh = mock.Mock(); gh._git_remote.return_value = ls
        rw = pf.audit_and_clean_stale_staging_branches(gh, repo_dir="/tmp", active_staging_branches=(f"{p}2026-12-10",), now=now)
        self._eq((rw.stale_branches, rw.deleted_branches), (exp, ()))
        self._ok({f"{p}manual-verify", f"{p}2026-99-99"} <= set(rw.active_branches))
        pushes: list[list[str]] = []
        gh._git_remote.side_effect = lambda a, **_k: ls if a[0] == "ls-remote" else (pushes.append(a), "")[1]
        rp = pf.audit_and_clean_stale_staging_branches(gh, repo_dir="/tmp", active_staging_branches=(f"{p}2026-12-10",), delete_stale=True, now=now)
        self._eq(rp.deleted_branches, exp)
        self._eq(pushes[0], ["push", f"--force-with-lease=refs/heads/{p}2026-12-08:{'1'*40}", "origin", "--", f":refs/heads/{p}2026-12-08"])
        self._ok(all(x not in " ".join(c) for c in pushes for x in ("release/2026-12-08", "manual-verify", "2026-99-99")))

    def test_ci_contract(self) -> None:
        res = pf.run_ci_contract_check()
        self._ok(res["ok"] and res["baseline_digest_path"] == pf.EXPECTED_BASELINE_DIGEST_PATH)
        with mock.patch("sys.stdout", new=io.StringIO()): self._eq(pf.main(["--ci-contract-check"]), 0)
        with mock.patch.object(disp, "DEFAULT_BASELINE_DIGEST_PATH", "/x.json"):
            with self._err(r"DEFAULT_BASELINE_DIGEST_PATH"): pf.run_ci_contract_check()
            with mock.patch("sys.stderr", new=io.StringIO()): self._eq(pf.main(["--ci-contract-check"]), 1)
        self._ok(hasattr(rt, "run_startup_preflight"))

if __name__ == "__main__":
    unittest.main()

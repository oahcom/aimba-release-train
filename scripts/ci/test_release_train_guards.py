"""Automated regression tests for minimal release_train_guards.py (python3 -I compatible)."""

from __future__ import annotations

from pathlib import Path
import tempfile
import threading
import unittest

import release_train_guards as guards
from release_train_guards import (
    FileETagCache,
    build_conditional_headers,
)


class TestReleaseTrainGuardsMinimalIncrement(unittest.TestCase):
    def test_deprecated_and_pr31_overlapping_symbols_removed(self) -> None:
        for removed_name in (
            "classify_github_rate_limit",
            "compute_backoff_seconds",
            "sleep_for_rate_limit",
            "validate_release_branch_transition",
            "ReleaseBranchState",
            "TransitionAction",
            "MergeStrategy",
            "detect_graphql_rate_limit",
            "RateLimitKind",
        ):
            self.assertFalse(hasattr(guards, removed_name), f"Deprecated symbol still present: {removed_name}")

    def test_build_conditional_headers(self) -> None:
        headers = build_conditional_headers({"Accept": "application/vnd.github+json"}, etag=' W/"abc123" ')
        self.assertEqual(headers["If-None-Match"], 'W/"abc123"')
        self.assertEqual(headers["Accept"], "application/vnd.github+json")
        self.assertNotIn("If-None-Match", build_conditional_headers({}, etag="   "))

    def test_file_etag_cache_persists_deletes_and_recovers_corrupt_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cache_path = Path(tmpdir) / "state" / "etag_cache.json"
            writer = FileETagCache(cache_path)
            self.assertIsNone(writer.get("pulls:open"))
            writer.delete("pulls:open")  # Deleting before file exists must be a clean no-op.

            writer.set("pulls:open", ' W/"etag-001" ')
            reader = FileETagCache(cache_path)
            cached = reader.get("pulls:open")
            self.assertEqual(cached, 'W/"etag-001"')
            self.assertEqual(build_conditional_headers(etag=cached)["If-None-Match"], 'W/"etag-001"')

            reader.delete("pulls:open")
            self.assertIsNone(FileETagCache(cache_path).get("pulls:open"))

            cache_path.write_text("{corrupt-json", encoding="utf-8")
            self.assertIsNone(reader.get("pulls:open"))
            reader.set("branches:main", '"etag-002"')
            self.assertEqual(FileETagCache(cache_path).get("branches:main"), '"etag-002"')

    def test_file_etag_cache_concurrent_threads_and_lock_protected_ops(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cache_path = Path(tmpdir) / "etag_concurrent.json"
            barrier = threading.Barrier(8)
            errors: list[BaseException] = []

            def worker(idx: int) -> None:
                try:
                    cache = FileETagCache(cache_path)
                    barrier.wait()
                    cache.set(f"endpoint:{idx}", f'"etag-{idx}"')
                    _ = cache.get(f"endpoint:{idx}")
                except BaseException as exc:  # pragma: no cover - surfaced in assertion below
                    errors.append(exc)

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

            self.assertEqual(errors, [])
            verifier = FileETagCache(cache_path)
            for idx in range(8):
                self.assertEqual(verifier.get(f"endpoint:{idx}"), f'"etag-{idx}"')


if __name__ == "__main__":
    unittest.main()

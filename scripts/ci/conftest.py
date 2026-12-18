"""Isolate persistent release-train staging-ref state from the host during tests."""
from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def _isolate_staging_ref_wal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIMBA_STAGING_REF_WAL_PATH", str(tmp_path / "staging-ref-wal.json"))

#!/usr/bin/env python3
"""Unit tests for mandatory tri-state verdict semantics (APPROVE / REJECT / UNKNOWN-as-bug)."""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from typing import Any
from unittest import mock

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from scripts.ci import _release_approval_verdict as rav
from scripts.ci import _release_train_turbo_helpers as turbo_helpers
from scripts.ci import pr_preflight_cli
from scripts.ci import release_approval as ra
from scripts.ci import release_train_owner_dispatch as owner_dispatch
from scripts.ci import release_train_owner_gate as owner_gate
from scripts.ci import release_train_owner_rejection as owner_rejection
from scripts.ci import release_train_pr_owner_gate as gate
from scripts.ci import release_train_status as rts

SHA_HEAD = "a" * 40
SHA_BASE = "1" * 40
SHA_MAIN = "9" * 40
SID_1 = "11111111-1111-4111-8111-111111111111"
SID_2 = "22222222-2222-4222-8222-222222222222"


def _block(
    *,
    owner: str = "J",
    sha: str = SHA_HEAD,
    session_id: str = SID_1,
    verdict: str = "APPROVE",
    rejected_prs: str = "none",
    summary: str = "Verified domain invariants and regression test coverage across touched files.",
    extra_lines: str = "",
) -> str:
    return (
        "AIMBA_RELEASE_APPROVAL:\n"
        f"owner: {owner}\n"
        f"release_sha: {sha}\n"
        f"session_id: {session_id}\n"
        f"verdict: {verdict}\n"
        f"rejected_prs: {rejected_prs}\n"
        f"summary: {summary}\n"
        f"{extra_lines}"
    )


def _make_pr(number: int = 4182, head_sha: str = SHA_HEAD) -> dict[str, Any]:
    return {
        "number": number,
        "title": f"PR #{number}",
        "baseRefName": "release/2026-12-14",
        "baseRefOid": SHA_BASE,
        "headRefName": f"feat/pr-{number}",
        "headRefOid": head_sha,
        "isDraft": False,
        "isCrossRepository": False,
        "author": {"login": "dev-user"},
        "labels": [],
    }


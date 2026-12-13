#!/usr/bin/env python3
"""Unit tests for public release-train status and PR boarding preflight."""
from __future__ import annotations

import datetime as dt
import errno
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

CI_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(CI_DIR))

import release_train
import release_train_status as status

release_train_status = status

REQUIRED = release_train.REQUIRED_CHECKS
HEAD = "abcdef1234567890abcdef1234567890abcdef12"
WORKER = "11111111-1111-4111-8111-111111111111"
REVIEWER_1 = "22222222-2222-4222-8222-222222222222"
REVIEWER_2 = "33333333-3333-4333-8333-333333333333"


def good_evidence(
    reply1="Review complete.\nFinal Verdict: APPROVE",
    reply2="Independent review.\nFinal Verdict: APPROVE",
):
    return (
        "<!-- AIMBA_REVIEW_EVIDENCE: "
        + json.dumps({
            "head_sha": HEAD,
            "worker_session": WORKER,
            "reviewer_1": REVIEWER_1,
            "reviewer_2": REVIEWER_2,
            "verdict": "APPROVE_2X",
            "reviewer_1_reply": reply1,
            "reviewer_2_reply": reply2,
        })
        + " -->"
    )


def green_checks():
    return [
        {
            "id": i,
            "name": name,
            "status": "completed",
            "conclusion": "success",
            "created_at": f"2026-12-05T00:00:{i:02d}Z",
            "app": {"id": release_train.REQUIRED_CHECKS_APP_ID},
        }
        for i, name in enumerate(REQUIRED, 1)
    ]


def good_pr(**overrides):
    data = {
        "number": 42,
        "head_sha": HEAD,
        "base_branch": "release/2026-12-05",
        "state": "open",
        "is_draft": False,
        "labels": [{"name": release_train.READY_LABEL}],
        "check_runs": green_checks(),
        "comments": [good_evidence()],
    }
    data.update(overrides)
    return data


def good_train(**overrides):
    data = {
        "train_status": "OPEN_FOR_INTEGRATION",
        "active_integration_branch": "release/2026-12-05",
        "today_branch": "release/2026-12-05",
        "next_branch": "release/2026-12-06",
        "reason": "Open",
    }
    data.update(overrides)
    return data


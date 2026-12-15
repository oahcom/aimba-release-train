"""Compatibility shim for bare and package imports of Turbo helpers.

Both import spellings resolve to one fully initialized canonical implementation.
"""
from __future__ import annotations

import sys
from pathlib import Path

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

import scripts.ci._release_train_turbo_helpers_impl as _impl

# Publish aliases only after the canonical implementation has completed import.
sys.modules["_release_train_turbo_helpers"] = _impl
sys.modules["scripts.ci._release_train_turbo_helpers"] = _impl
setattr(sys.modules["scripts.ci"], "_release_train_turbo_helpers", _impl)

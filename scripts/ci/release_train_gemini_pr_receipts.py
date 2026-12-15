#!/usr/bin/env python3
"""Thin compatibility facade for Gemini PR review receipts (delegates to release_train_receipt_ledger)."""
from __future__ import annotations

from typing import Any, Dict, Optional, Sequence, Tuple

if __package__:
    from .release_train_evidence import parse_strict_final_verdict, validate_reviewer_prompt_bindings
    from . import release_train_receipt_ledger as _ledger
else:
    from release_train_evidence import parse_strict_final_verdict, validate_reviewer_prompt_bindings
    import release_train_receipt_ledger as _ledger

HMAC_KEY_FILE_ENV = _ledger.HMAC_KEY_FILE_ENV


def record_gemini_pr_review_receipt(*args: Any, **kwargs: Any) -> Dict[str, Any]:
    kwargs.setdefault("strict_verdict_fn", parse_strict_final_verdict)
    kwargs.setdefault("prompt_binding_fn", validate_reviewer_prompt_bindings)
    return _ledger.record_gemini_pr_review_receipt(*args, **kwargs)


def verify_gemini_pr_review_receipt(*args: Any, **kwargs: Any) -> Tuple[Optional[Dict[str, str]], str]:
    kwargs.setdefault("strict_verdict_fn", parse_strict_final_verdict)
    kwargs.setdefault("prompt_binding_fn", validate_reviewer_prompt_bindings)
    return _ledger.verify_gemini_pr_review_receipt(*args, **kwargs)


def main(argv: Optional[Sequence[str]] = None) -> int:
    return _ledger.main(
        argv,
        strict_verdict_fn=parse_strict_final_verdict,
        prompt_binding_fn=validate_reviewer_prompt_bindings,
    )


if __name__ == "__main__":
    raise SystemExit(main())

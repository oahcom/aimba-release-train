#!/usr/bin/env python3
"""Thin CLI forwarding shell for record-pr-review (delegates to release_train_receipt_ledger)."""
from __future__ import annotations
if __package__:
    from .release_train_evidence import parse_strict_final_verdict, validate_reviewer_prompt_bindings
    from .release_train_receipt_ledger import main as _ledger_main
else:
    from release_train_evidence import parse_strict_final_verdict, validate_reviewer_prompt_bindings
    from release_train_receipt_ledger import main as _ledger_main

def main(argv=None) -> int:
    return _ledger_main(argv, strict_verdict_fn=parse_strict_final_verdict, prompt_binding_fn=validate_reviewer_prompt_bindings)

if __name__ == "__main__":
    raise SystemExit(main())

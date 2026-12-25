# aimba-release-train

Standalone release train orchestration, integration evidence audit, and Owner approval logic extracted from `oahcom/AiMemoryBrainArchitecture`.

## Structure
- `scripts/ci/gh_transient_retry.py` — bounded transient retry, symlink-safe atomic staging clone, and paginated REST fallback helpers
- `scripts/ci/release_train.py` — main release train orchestrator
- `scripts/ci/release_train_integration.py` — integration diagnostics & evidence checks
- `scripts/ci/release_train_evidence.py` — review & integration evidence schema, strict verdict parser & verifier
- `scripts/ci/release_train_receipt_ledger.py` — HA Gemini bridge dispatch & immutable receipt ledger
- `scripts/ci/release_train_phase2.py` — phase-2 promotion logic
- `scripts/ci/release_approval.py` — ChatGPT Owner A-I approval dispatch & parsing
- `scripts/ci/release_train_status.py` — status file schema & atomic updates
- `scripts/ci/test_release_*.py` — unit & integration test suites
- `docs/T8_release_train_owner_audit.*.md` — Owner audit contract docs
- `docs/RELEASE_TRAIN_MANUAL.{zh-CN,en}.md` — Release train usage, ops, parameter, and troubleshooting manual

## `vm43-ops` Integration
- `vm43-ops` executes release-train runs via `run_from_main.sh`, fetching `scripts/ci` and `14-ai-development/prompts` directly from `oahcom/aimba-release-train` (`main`).
- Minimum token permission for fetching this private repository: `GH_TOKEN` with `Contents: Read` on `oahcom/aimba-release-train`.

## Owner Eval Dispatcher Contract (`scripts/ci/chatgpt_eval_dispatch.py`)
- **Production Caller Chain**: `aimba-release-train.service` -> `/opt/aimba-release-train/run_from_main.sh` -> `scripts/ci/release_train.py --chatgpt-eval-cmd "/srv/chatgpt-session-ops/.venv/bin/python /var/lib/aimba-release-train/main-scripts/scripts/ci/chatgpt_eval_dispatch.py"` -> `release_train_owner_gate.py` -> `release_approval.dispatch_owner_eval_with_retry()`.
- **I/O & Exit Contract (Fail-Closed)**:
  - `stdin`: complete Owner review prompt; `stdout`: harvested assistant reply text; `stderr`: `chatgpt_eval_dispatch: verified_conversation_id=<uuid> account=<acct>` plus Fail-Closed diagnostics.
  - Non-zero exits (`2` empty stdin, `3` empty reply, `4` missing/empty digest, `5` stale digest, `6` invalid digest JSON, `7` `head_sha` mismatch, or uncaught `RuntimeError`/`ValueError`) abort dispatch Fail-Closed in `dispatch_owner_eval_with_retry()`.
- **Environment Contract**:
  - `AIMBA_EXPECTED_MAIN_SHA`: required 40-char lowercase hex SHA (set by `release_train_owner_gate.py`).
  - `AIMBA_BASELINE_DIGEST_PATH`: JSON baseline digest path (default `/var/lib/aimba/baseline_digest.md`, matching `sync_aimba_baseline.py` single-source producer; must be a valid JSON object containing `head_sha`, `required_contexts`, `architecture_red_lines`).
  - `AIMBA_BASELINE_MAX_AGE_SECONDS`: freshness limit in seconds (default `3600`).
  - `AIMBA_DISPATCH_OUTCOME_UNKNOWN_RETRIES`: integer in `[0, 5]` (default `2`; invalid values raise `ValueError` Fail-Closed).
  - `AIMBA_OWNER_ACCOUNT`: optional explicit override (defaults to `auto` delegated to `so-mcp`).
  - `AIMBA_OWNER_CREATE_TIMEOUT_SECONDS` / `AIMBA_OWNER_SEND_TIMEOUT_SECONDS`: per-phase polling timeout in seconds (default `1800`; only `queued`, `running`, `pending` continue polling, while `failed` or any unknown/other terminal status fails closed immediately).

## Local Testing
```bash
python3 -m pytest -q scripts/ci/test_release_*.py
```

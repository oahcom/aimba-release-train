# aimba-release-train

Standalone release train orchestration, integration evidence audit, and Owner approval logic extracted from `oahcom/AiMemoryBrainArchitecture`.

## Structure
- `scripts/ci/gh_transient_retry.py` — bounded transient retry, symlink-safe atomic staging clone, and paginated REST fallback helpers
- `scripts/ci/release_train.py` — main release train orchestrator
- `scripts/ci/release_train_integration.py` — integration diagnostics & evidence checks
- `scripts/ci/release_train_integration_evidence.py` — integration evidence contract verifier
- `scripts/ci/release_train_phase2.py` — phase-2 promotion logic
- `scripts/ci/release_approval.py` — ChatGPT Owner A-I approval dispatch & parsing
- `scripts/ci/release_train_status.py` — status file schema & atomic updates
- `scripts/ci/test_release_*.py` — unit & integration test suites
- `docs/T8_release_train_owner_audit.*.md` — Owner audit contract docs

## `vm43-ops` Integration
- `vm43-ops` executes release-train runs via `run_from_main.sh`, fetching `scripts/ci` and `14-ai-development/prompts` directly from `oahcom/aimba-release-train` (`main`).
- Minimum token permission for fetching this private repository: `GH_TOKEN` with `Contents: Read` on `oahcom/aimba-release-train`.

## Local Testing
```bash
python3 -m pytest -q scripts/ci/test_release_*.py
```

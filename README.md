# aimba-release-train

Standalone release train orchestration, integration evidence audit, and Owner approval logic extracted from `oahcom/AiMemoryBrainArchitecture`.

## Structure
- `scripts/ci/release_train.py` — main release train orchestrator
- `scripts/ci/release_train_integration.py` — integration diagnostics & evidence checks
- `scripts/ci/release_train_phase2.py` — phase-2 promotion logic
- `scripts/ci/release_approval.py` — ChatGPT Owner A-I approval dispatch & parsing
- `scripts/ci/release_train_status.py` — status file schema & atomic updates
- `scripts/ci/test_release_*.py` — unit & integration test suites
- `docs/T8_release_train_owner_audit.*.md` — Owner audit contract docs

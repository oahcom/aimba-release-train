# Release Train Manual (Usage, Architecture, Operations, Parameters & Troubleshooting)

This document is the complete practical usage, architecture, and operations manual for `oahcom/aimba-release-train`, covering: **how to board the train, the six core functional modules and source-level mechanics, self-service CLI tools, how production runs, how parameters work, how to diagnose stalled cycles from logs, and non-negotiable operational guardrails**.

- Repository structure and `chatgpt_eval_dispatch.py` contract: `README.md`
- Repository development and review baseline: `.ai/BASELINE_PROMPT.md`
- Owner A–I separation of duties and merge-readiness audit: `docs/T8_release_train_owner_audit.en.md`
- Host permissions, deployment, and systemd changes: `docs/OPS_GUIDE.md` in `oahcom/vm43-ops`

---

## 1. Two Release Train Modes and Managed Repositories

All managed repository profiles live under `scripts/ci/config/repo-profiles/*.json` and operate in one of two modes:

| Repository | Mode | Current Status | Scheduling | Core Gates & Merge Flow |
| :--- | :--- | :--- | :--- | :--- |
| `oahcom/AiMemoryBrainArchitecture` | `daily_batch_ff` (daily batch fast-forward) | Enabled (`enabled: true`) | Persistent daemon `aimba-release-train-turbo.service` | PRs pass `owner_gate` into daily `release/YYYY-MM-DD`, then attested batch replay + Owner A–K approval fast-forwards `main` |
| `oahcom/chatgpt-session-ops` | `single_pr_squash` (single-PR squash merge) | Enabled (`enabled: true`) | Systemd timer `aimba-release-train-cso.timer` (every 30 minutes at :00/:30 CST) | Requires 2 rounds × 2 valid Gemini HMAC review receipts + 9 required CI checks → atomic unlock & squash merge → relock `main` → auto-deploy `so-mcp` (failure opens circuit breaker) |
| `oahcom/aimba-release-train` | `single_pr_squash` | Disabled by default (`enabled: false`) | Manual / authorized script trigger | `oahcom__aimba-release-train.json` sets `require_review_evidence=false` (automated check verifies `pytest` only; independent review approval is enforced by repository governance workflow); calls `release_train_single_pr._unlock_merge_and_relock` to atomically unlock, merge, and relock `main` |

---

## 2. Developer / Agent Boarding Workflow

### 1. Submitting PRs to `AiMemoryBrainArchitecture` (Daily Batch Train)
1. **Branch baseline**: Cut feature branches from the current CST day's `release/YYYY-MM-DD`, and set the PR `base` to `release/YYYY-MM-DD` (never target `main` directly, except authorized hotfix PRs carrying the hotfix label).
2. **Issue linking**: State the linked Issue in the PR title or body (e.g., `Fixes #1234`), and never reference the PR's own number as an Issue.
3. **Publish dual-review evidence**: After independent blind review, write `AIMBA_REVIEW_EVIDENCE` using the repository's unified publisher script (never hand-craft or forge evidence blocks):
   ```bash
   python3 scripts/ci/publish_review_evidence.py --help
   ```
4. **Optional local preflight**: Run the same preflight checks used by the production train to validate prompts and receipts before boarding:
   ```bash
   python3 scripts/ci/pr_preflight_cli.py --help
   ```
5. **Automated pipeline**: Once CI is green and `ready-for-release` is applied, `owner_gate` validates and squash-merges the PR into daily `release/YYYY-MM-DD`; the `turbo` train then packs verified commits, replays them, dispatches Owner final approval, and fast-forwards `main`.

### 2. Submitting PRs to `chatgpt-session-ops` (Single-PR Train)
1. Target `main` directly, keeping `max_diff_bytes <= 28672` (28 KiB) with all 9 required CI checks passing.
2. Provide 2 rounds × 2 valid HMAC-signed Gemini review receipts (verified against `/etc/aimba/gemini-receipt-hmac.key`).
3. Wait for `aimba-release-train-cso.timer` (every 30 minutes) to merge and trigger `so-mcp` deployment. If deployment fails, `/var/lib/aimba-release-train/circuit-open-oahcom_2fchatgpt-session-ops.json` is written and blocks further merges until recovered.

---

## 3. Core Functional Modules & Source-Verified Architecture

The six modules below map directly to the production codebase under `scripts/ci/`; every file path, function name, environment variable, and protocol matches the verified source tree.

### 3.1 PR Admission & Auto-Merge Engine (Owner Gate)
- **Core modules**: `scripts/ci/pr_owner_gate.py`, `scripts/ci/owner_gate_http_trigger.py`, `scripts/ci/owner_gate_state.py`, `scripts/ci/owner_gate_receipt_sig.py`, `scripts/ci/_owner_gate_receipt_reuse.py`, `scripts/ci/owner_scope_roster.py`, `scripts/ci/owner_rejection.py`, `scripts/ci/_release_train_auto_merge.py`, `scripts/ci/config/release-owners.json`.
- **Dual-trigger mechanism (periodic polling + OIDC real-time HTTP trigger)**:
  - **Periodic polling**: `pr_owner_gate.scan_release_prs_for_owner_gate` scans eligible PRs targeting the daily release branch (bounded by `AIMBA_OWNER_GATE_POLLING_ENABLED`, `AIMBA_OWNER_GATE_MAX_PRS_PER_CYCLE`, and `AIMBA_OWNER_GATE_TIME_BUDGET_SECONDS`).
  - **GitHub Actions OIDC real-time trigger**: `owner_gate_http_trigger.OwnerGateHttpTriggerServer` listens on loopback `127.0.0.1:8794` (configurable via `AIMBA_OWNER_GATE_HTTP_HOST`, `AIMBA_OWNER_GATE_HTTP_PORT`, `AIMBA_OWNER_GATE_HTTP_TRIGGER_ENABLED`), exposing `POST /v1/owner-gate/trigger` and `GET /healthz`. `verify_oidc_token` enforces RS256 verification against the pinned issuer `https://token.actions.githubusercontent.com`, pinned JWKS URL `https://token.actions.githubusercontent.com/.well-known/jwks` (`AIMBA_OWNER_GATE_OIDC_JWKS_URL` rejects non-pinned overrides), `AIMBA_OWNER_GATE_OIDC_AUDIENCE`, `AIMBA_OWNER_GATE_OIDC_ALLOWED_OWNER` / `AIMBA_OWNER_GATE_OIDC_ALLOWED_REPO`, and `AIMBA_OWNER_GATE_OIDC_WORKFLOW_PATH`, then dispatches single-PR evaluation via `dispatch_single_pr_owner_gate`.
- **Dynamic file-path routing across 11 Owners (A–K)**:
  - `owner_scope_roster.py` loads `scripts/ci/config/release-owners.json` (`schema_version: 2`, `chief_owner: "A"`), computing impacted owners via `resolve_impacted_owners` and `map_changed_paths_to_owners`:
    - **Domain Owners A–J**: matched by `path_prefixes` and `root_files`; Owner `I` (Security & Governance) additionally defines `bilateral_path_keywords` (`forget`, `fence`, `authorization`, `security`, `retention`, `legal_hold`) so security-sensitive paths trigger bilateral review.
    - **Cross-cutting Owner K**: configured with `cross_cutting: true` and `blocks_on_style_nits: false`; triggered whenever changed files match `trigger_extensions` (`.rs`, `.py`, `.sh`, `.yml`, `.yaml`, `.toml`, `.json`, `.ts`, `.js`, `.go`) to guard against over-engineering.
    - **Orphan fallback & two-stage approval**: unmapped paths safely fall back to Chief Owner `A`; impacted module owners run independently in Stage 1, followed by Chief Owner `A` final approval in Stage 2.
- **Ed25519 receipt signing & Dual-DB cross-round reuse**:
  - `owner_gate_receipt_sig.py` signs and verifies Owner Gate receipts with Ed25519 under domain prefix `aimba-owner-gate-receipt-v1` (`sign_owner_gate_receipt`, `verify_owner_gate_receipt_signature`), controlled by `AIMBA_OWNER_GATE_SIGNING_KEY_PATH`, `AIMBA_OWNER_GATE_SIGNING_PUBKEY`, and `AIMBA_OWNER_GATE_REQUIRE_SIGNING`.
  - `_owner_gate_receipt_reuse.py` performs read-only Dual-DB lookups across Gemini receipts and ChatGPT `chatgpt_jobs` (`find_reusable_owner_approval_in_receipts`, `find_per_pr_owner_scope_approval_in_receipts`), reusing valid canonical or domain-scope approvals within `DEFAULT_DOMAIN_SCOPE_MAX_AGE_SECONDS` (`86400.0` seconds) while blocking reuse if a newer unresolved rejection exists.
- **Auto squash-merge, rejection bounce-back & attempt deduplication**:
  - Approved PRs are merged by `_release_train_auto_merge.maybe_auto_squash_merge` / `apply_auto_squash_merge_for_action` (controlled by `AIMBA_OWNER_GATE_AUTO_SQUASH_MERGE`, default enabled), which re-verifies live PR state and review evidence before running `--squash --match-head-commit <head_sha>` while preserving full `%B` commit bodies into daily `release/YYYY-MM-DD`.
  - On rejection, `owner_rejection.py` (`parse_rejection_scope`, `isolate_and_replay_remaining_prs`, `notify_rejected_integrated_prs`, `DEFAULT_MAX_OWNER_REJECT_ROUNDS = 3`) parses rejected PR scope, isolates and replays remaining commits, and posts traceable rejection comments back to the PRs.
  - `owner_gate_state.py` manages `pr_owner_gate_attempts.json` under file locks (`try_reserve_attempt_with_lock`, `mark_attempt_outcome_with_lock`, `release_reserved_attempt_on_transient_error_with_lock`) to deduplicate per `(PR, head_sha)` attempts and bound concurrency (`AIMBA_OWNER_GATE_MAX_CONCURRENT_PRS`, `AIMBA_OWNER_GATE_MAX_IN_FLIGHT_DISPATCHES`, `AIMBA_OWNER_GATE_STALE_ATTEMPT_TTL_SECONDS`). Transient failures release the reservation cleanly; explicit retry commands or labels allow controlled re-dispatch.

### 3.2 Daily Release Branch Lifecycle & Watchdog
- **Core modules**: `scripts/ci/release_train_main_sync.py`, `scripts/ci/release_train_turbo.py`, `scripts/ci/_release_train_turbo_lifecycle.py`, `scripts/ci/_release_train_turbo_helpers.py`, `scripts/ci/_release_train_integration_sync.py`, `scripts/ci/release_train_locking.py`, `scripts/ci/release_train_github.py`.
- **`main` reverse-sync (`main_sync`)**:
  - `release_train_main_sync.sync_main_to_active_release` checks whether `main` contains commits not yet present on the active daily `release/YYYY-MM-DD` branch, creating or reusing a trusted `sync/main-to-release-YYYY-MM-DD` PR labeled `sync-main-to-release` (`is_trusted_sync_pr_for_main` verifies commit author trust). On merge conflicts, `default_ai_conflict_resolver` can attempt path-validated conflict resolution; unresolvable conflicts surface as `blocker_kind=main_sync_blocked`.
- **Post-midnight CST rollover retarget (`rollover_retarget`)**:
  - `_release_train_turbo_lifecycle.current_cst_date` anchors the active daily branch to CST. Once the date rolls over, `_release_train_integration_sync.retarget_rollover_open_prs` discovers open PRs targeting older `release/*` bases (`_discover_older_release_bases`) and safely retargets them to the new daily `release/YYYY-MM-DD`, emitting structured `rollover_retarget` (or `rollover_retarget_refused`) audit logs.
- **Release branch protection reconciliation & `main` lock watchdog**:
  - `_release_train_turbo_helpers.run_pre_cycle_governance_hooks` reconciles daily release branch protection before each cycle when `reconcile_daily_release_branches` is enabled, emitting `release_protection_reconciled`.
  - `release_train.ensure_branch_locks` → `release_train_locking._ensure_branch_locks_impl` works with `release_train_github.GitHubCLI.get_branch_protection` and Profile flags `watchdog_enabled` / `lock_main`: it fails closed if `watchdog_enabled` is `false`, otherwise keeps `main` locked and protected while honoring active Phase 2 transaction checkpoints (`recover_phase2_checkpoint`).

### 3.3 Batch Promotion & Conflict Self-Healing Pipeline (Phase 0 → Staging Replay → Final Review → Bisect Isolation → Phase 2 Fast-Forward)
- **Core modules**: `scripts/ci/release_train.py`, `scripts/ci/release_train_stages.py`, `scripts/ci/release_train_selection.py`, `scripts/ci/release_train_selection_replay.py`, `scripts/ci/_release_train_batch_floor.py`, `scripts/ci/_release_train_attested_replay.py`, `scripts/ci/_release_train_integration_sync.py`, `scripts/ci/_release_train_issue_bundle.py`, `scripts/ci/release_train_issue_binding.py`, `scripts/ci/_release_train_integrated_conflict_guard.py`, `scripts/ci/release_train_convergence.py`, `scripts/ci/release_train_convergence_runner.py`, `scripts/ci/release_train_promotion_isolation.py`, `scripts/ci/release_train_promotion_split.py`, `scripts/ci/release_train_phase2.py`, `scripts/ci/release_train_issue_close.py`, `scripts/ci/release_train_issue_bounce_back.py`.
- **End-to-end data flow**:
  1. **Phase 0 preflight & unverified commit isolation**: `release_train.run_release_train` invokes `release_train_stages.stage_preflight_and_branch` and `prepare_staging_workspace` to set up an isolated staging workspace; `release_train_selection.audit_and_replay_integration_branch` and `release_train_selection_replay._audit_with_isolation_slot_budget` audit integrated commits ahead of `main`. With `AIMBA_ISOLATE_UNVERIFIED_INTEGRATED=1`, unverified commits are isolated and skipped so one bad commit does not stall valid peers.
  2. **Issue / atomic-unit binding & physical hard cap**: `release_train_issue_binding.extract_linked_issue_numbers` extracts linked Issues from PR metadata, title, and body (excluding PR self-references); `_release_train_issue_bundle.build_unified_atomic_units` groups same-Issue commits and legacy-commit + attestation-patch pairs into atomic units; `_release_train_attested_replay.prepare_staging_attested_batch` truncates by distinct Issue/unit slots while capping physical commits via `AIMBA_HARD_MAX_COMMITS_PER_BATCH`.
  3. **Batch floor, tail drain & `cap_deferred` refill replay**:
     - `_release_train_batch_floor.py` (`count_net_effective_issues`, `bill_unit_issue_quota`, `resolve_min_commits`, `resolve_tail_drain_seconds`) evaluates `AIMBA_MIN_ISSUES_PER_BATCH` and `AIMBA_BATCH_TAIL_DRAIN_SECONDS`; underfilled batches within the tail-drain window emit `batch_floor_decision` and pause as `batch_underfilled_waiting`.
     - When first-wave replay ejects conflicts or skips already-landed commits, `_release_train_integration_sync.refill_cap_deferred_window` pulls replacement candidates from `cap_deferred` for up to `AIMBA_MAX_CAP_DEFERRED_REFILL_ROUNDS` rounds (default `8`, cap `64`), preserving 5-way partition conservation and atomic sibling rollback.
     - On non-contiguous prefix truncation, `_resolve_partial_batch_convergence_ref` runs a fail-closed reverse-merge precheck against the full `release/*` branch.
  4. **Conflict escalation counter & AI-assisted convergence**:
     - Repeated replay conflicts on an integrated commit are tracked in `integrated_conflict_replay_state.json` by `_release_train_integrated_conflict_guard.invoke_eject_replay_failures`; once hits reach `AIMBA_INTEGRATED_CONFLICT_ESCALATION_THRESHOLD` (default `2`, valid range `[1, 20]`), escalation is triggered.
     - `release_train_convergence.py` (`find_blocking_ancestors`, `check_convergence_guardrails`) identifies blocking ancestors and validates guardrails; `release_train_convergence_runner.py` (`execute_convergence_action`, `run_transient_convergence_hook`) runs `AIMBA_CONVERGENCE_AI_CMD` inside an isolated worktree to synthesize and attest a convergence fix without dirtying the primary workspace.
  5. **Owner final review & bisect isolation**:
     - `release_train_promotion_split.promote_decoupled_batch` and `release_train_promotion_isolation.py` (`SubsetProbeCache`, `run_bisect_probe`, `_run_chunk_bisect_and_verify`, `_run_owner_approval_isolation_loop`) prevent Head-of-Line (HOL) blocking: when a chunk fails CI or is rejected by Owner final review, the train bisects at atomic-unit granularity to isolate bad commits/units while promoting healthy ones. CI queue timeouts (`CIQueueTimeoutError`) are distinguished from code failures so healthy batches are never split unnecessarily.
  6. **Phase 2 atomic fast-forward & Issue auto-close / bounce-back**:
     - After approval, `release_train_stages.stage_promotion_and_rotation` → `release_train_locking.execute_phase2_promotion_with_toctou` → `release_train_phase2.run_phase2_promotion` writes a transaction checkpoint and atomically unlocks `main`, fast-forwards `main`, relocks `main`, and syncs the daily release branch.
     - Post-promotion, `release_train_issue_close._close_linked_issues_after_main_push` idempotently closes linked open Issues; for PRs ejected during replay or isolation, `release_train_issue_bounce_back.bounce_back_linked_issues` idempotently reopens, labels, and comments on linked Issues.

### 3.4 Single-PR Squash Mode (`single_pr_squash`), Deployment Circuit Breaker & Emergency Hotfix Lane
- **Core modules**: `scripts/ci/release_train_single_pr.py`, `scripts/ci/config/repo-profiles/*.json`.
- **Diff cap & sensitive file glob guards**:
  - `run_single_pr_squash` enforces `merge_strategy.max_diff_bytes` (`28672` bytes for both `oahcom__chatgpt-session-ops.json` and `oahcom__aimba-release-train.json`, rejecting larger PRs with `diff_too_large`).
  - Changes matching `post_merge_deploy.deploy_unit_globs` (`deploy/**/*.service`, `deploy/**/*.timer`, `deploy/**/*.socket`, `deploy/**/*.conf`) or `lockfile_globs` (`**/Cargo.lock`, `**/package-lock.json`, `**/poetry.lock`, `**/uv.lock`, `**/yarn.lock`, `**/pnpm-lock.yaml`) are blocked from unattended auto-merge.
- **2×2 Gemini HMAC review receipts**:
  - When `require_review_evidence: true` (e.g., `oahcom/chatgpt-session-ops`), `_verify_receipts` verifies `clean_review_rounds: 2` × `reviews_per_round: 2` valid HMAC-signed receipts using `/etc/aimba/gemini-receipt-hmac.key`, alongside all 9 required CI checks declared in the repo profile.
- **Atomic merge, auto-deploy & circuit breaker**:
  - Eligible PRs are merged via `_unlock_merge_and_relock` (unlock `main` → squash merge → relock `main`).
  - When `deploy_service` is configured (e.g., `so-mcp`), `_run_deploy` runs `sudo -n /usr/local/sbin/svc-deploy so-mcp`. If deployment fails, `_safe_write_cb` atomically writes the circuit-breaker file (`circuit-open-oahcom_2fchatgpt-session-ops.json`, rejecting symlinks); subsequent runs return `blocker_kind: "circuit_open"` and halt merges until cleared.
- **`priority:p0-hotfix` emergency lane**:
  - When `hotfix_priority.enabled` is `true`, `owner_gate_state.verify_trusted_p0_hotfix_actor` verifies that `priority:p0-hotfix` was applied by a member of `trusted_logins` (`oahcom`, `oahcom0831-design`), and `release_train_selection.sort_prs_with_p0_hotfix` prioritizes verified hotfix PRs ahead of normal candidates.

### 3.5 High Availability, Security Gates & Crash Recovery Foundation
- **Core modules**: `scripts/ci/release_train_receipt_ledger.py`, `scripts/ci/release_train_evidence.py`, `scripts/ci/_release_train_gemini_somcp.py`, `scripts/ci/chatgpt_eval_dispatch.py`, `scripts/ci/release_train_drift_gate.py`, `scripts/ci/release_train_eleven_questions.py`, `scripts/ci/release_train_prompt_budget.py`, `scripts/ci/release_train_locking.py`, `scripts/ci/release_train_signal_guard.py`, `scripts/ci/_release_train_turbo_runtime.py`, `scripts/ci/_release_train_turbo_helpers.py`, `scripts/ci/_release_train_promotion_split_helpers.py`.
- **Dual-instance Gemini Bridge HA, ChatGPT fallback & immutable SQLite ledger**:
  - `release_train_receipt_ledger.py` targets dual local Gemini Bridge instances (`DEFAULT_GEMINI_BRIDGE_URLS = "http://127.0.0.1:3394,http://127.0.0.1:3393"`) and persists verified receipts to an immutable SQLite ledger `receipts.sqlite3` (read-only verification enforced via `open_readonly_sqlite` authorizer + HMAC validation). `_release_train_gemini_somcp.py` (`extract_gemini_reviewer_receipt_from_somcp`, `verify_somcp_turn_provenance`) verifies `so-mcp` turn provenance and archive envelopes.
  - Under `AIMBA_EVAL_PROVIDER=gemini_with_chatgpt_fallback`, `chatgpt_eval_dispatch.py` tries `_try_gemini_primary` first and falls back to `_dispatch_with_retry` on `so-mcp` ChatGPT queues for fallback-eligible errors, while validating `AIMBA_BASELINE_DIGEST_PATH` and `AIMBA_EXPECTED_MAIN_SHA`.
- **`AIMBA_REVIEW_EVIDENCE` verification**:
  - `release_train_evidence.py` (`verify_review_evidence`, `validate_schema_version_and_v2_fields`) enforces the V2 11-field schema past `AIMBA_EVIDENCE_SCHEMA_V2_CUTOFF` (default `2026-12-10T06:00:00Z`, blocking downgrade to V1), binding `head_sha`, independent `worker`/`reviewer_1`/`reviewer_2` session isolation, and SQLite provenance checks.
- **Domain scope filtering, 11-question adversarial audit & prompt byte budget**:
  - `release_train_drift_gate.py` (`scope_owner_review_context`, `filter_diff_summary_for_domain`) filters diff summaries to each Owner's domain scope.
  - `release_train_eleven_questions.py` (`AIMBA_ELEVEN_QUESTIONS_AUDIT`, `validate_eleven_questions_reply`) requires substantive `Q1:`–`Q11:` answers prior to the final approval block; missing or boilerplate responses fail closed.
  - `release_train_prompt_budget.py` (`enforce_owner_prompt_byte_budget`) enforces a strict `PROMPT_HARD_BYTE_LIMIT = 28_000` ceiling (`<= 27_999` UTF-8 bytes), trimming oversized diffs with a truncation notice while preserving `Fail-Closed Hard Floor` and approval blocks intact.
- **Stall circuit breaker, WAL crash recovery, graceful SIGTERM shutdown & health probe**:
  - **Stall breaker (`STALL_CIRCUIT_OPEN`)**: `_release_train_turbo_helpers.compute_stall_fingerprint` computes a normalized topology fingerprint; repeating the same blocker for `AIMBA_STALL_BREAKER_THRESHOLD` cycles (default `2`; `ci_timeout`, `rate_limit`, `lock_contention` exempt; `batch_underfilled_waiting` uses a separate bounded threshold) emits `ALERT [STALL_CIRCUIT_OPEN]` from `release_train_turbo.py`.
  - **WAL recovery & startup GC**: `release_train_locking.recover_phase2_checkpoint` idempotently recovers interrupted Phase 2 checkpoints; `_release_train_promotion_split_helpers.CleanupWAL` tracks temporary directories and remote staging branches as WAL tombstones so startup GC reaps orphans under lock and logs `startup_gc_done`.
  - **Graceful SIGTERM cleanup budget**: `release_train_signal_guard.ShutdownSignalGuard` (default `cleanup_budget_seconds = 24.0`, `child_terminate_grace_seconds = 3.0`) tracks child process groups and terminates descendants cleanly before running bounded temp/remote cleanup, coordinated with `_release_train_turbo_runtime.py` (`AIMBA_TURBO_STOP_GRACE_SECONDS` default `30.0`, `AIMBA_TURBO_SUBPROCESS_GRACE_SECONDS` default `1.0`).
  - **Structured health probe (`[aimba-health-v1]`)**: `_release_train_turbo_helpers.emit_aimba_health_v1` and `release_train_single_pr._emit_health_v1_cycle_ok` emit machine-readable `[aimba-health-v1]` JSON lines (`ready`, `cycle_ok`, `fatal`) to stdout for host health checks.

### 3.6 Developer Self-Service CLI Toolchain (Verified Commands)
All commands below are executed from the repository root (or snapshot directory), with flags verified directly against `--help`:

1. **`scripts/ci/publish_review_evidence.py` — Publish canonical 11-field dual-review evidence**
   - **When to use**: After completing independent blind review (`Builder != R1 != R2`), to generate, locally self-verify, and publish `AIMBA_REVIEW_EVIDENCE` on the PR (never hand-craft).
   - **Key flags**: `--repo`, `--pr`, `--worker-session`, `--reviewer-1`, `--reviewer-2` (required); optional `--head-sha`, `--review-provider`, `--reviewer-1-provider`, `--reviewer-2-provider`, `--session-db`, `--supersedes-commit`, `--combine-with-commit`, `--integration-commit-sha`, `--dry-run`, `--json`.
   - **Example (verify locally with `--dry-run` first, then remove `--dry-run` to publish)**:
     ```bash
     python3 scripts/ci/publish_review_evidence.py \
       --repo oahcom/AiMemoryBrainArchitecture \
       --pr 1234 \
       --worker-session "<worker_session_id>" \
       --reviewer-1 "<r1_session_id>" \
       --reviewer-2 "<r2_session_id>" \
       --dry-run --json
     ```

2. **`scripts/ci/pr_preflight_cli.py` — Self-service PR preflight & receipt-reuse checker**
   - **When to use**: Before boarding the train, to run the exact production prompt builders, owner routing, orphan-path checks, receipt-reuse lookup, and optional pre-dispatch/stamping.
   - **Key flags**: `--pr`, `--base`, `--head` (required); optional `--repo`, `--repo-root`, `--expected-main-sha`, `--title`, `--changed-file` (repeatable), `--layer {1,2,both}`, `--strict-orphans`, `--dispatch`, `--eval-cmd`, `--provider {gemini_with_chatgpt_fallback,gemini,chatgpt}`, `--session-db`, `--max-workers`, `--include-prompts`, `--stamp-release-gate`, `--attempt-state-file`, `--post-comment-cmd`.
   - **Example (local routing & receipt-reuse preflight without external model dispatch)**:
     ```bash
     python3 scripts/ci/pr_preflight_cli.py \
       --repo oahcom/AiMemoryBrainArchitecture \
       --pr 1234 \
       --base "<release_base_sha>" \
       --head "<pr_head_sha>" \
       --expected-main-sha "<main_head_sha>" \
       --layer both
     ```

3. **`scripts/ci/release_train_preflight.py` — CI contract & static baseline check**
   - **When to use**: After modifying scripts, repo profiles, or required check configs under `scripts/ci/`, before opening or merging a PR.
   - **Key flags**: `--ci-contract-check` (required), `--repo-root` (optional).
   - **Example**:
     ```bash
     python3 scripts/ci/release_train_preflight.py --ci-contract-check
     ```

---

## 4. Daily Production Operations & Troubleshooting Commands (`vm-43-ubuntu`)

### 1. Key Directories and State Files
- **Fetch & immutable snapshot entrypoint**: `/opt/aimba-release-train/run_from_main.sh` (on startup, sparse-fetches `scripts/ci`, `scripts/ops`, and `14-ai-development/prompts` from `oahcom/aimba-release-train` `main` into cache `/var/lib/aimba-release-train/main-scripts`, materializes an immutable snapshot under `/var/lib/aimba-release-train/main-scripts-snapshots/<HEAD_SHA>`, and executes from that snapshot to prevent mid-run overwrite).
- **State directory `/var/lib/aimba-release-train/`**:
  - `status.json` and `status-oahcom__*.json`: `status.json` is the default status file in `release_train_status.py`, used by AMBA `aimba-release-train-turbo.service` (which does not pass `--status-file`) to record the latest cycle summary; `status-oahcom__<repo>.json` are the per-repo isolated status paths declared under `state_isolation.status_file` in `scripts/ci/config/repo-profiles/*.json` (used for multi-repo / single-PR runtime isolation).
  - `release-train.lock` / `release-train-oahcom__chatgpt-session-ops.lock`: Repository-level concurrency lock files.
  - `integrated_conflict_replay_state.json`: Conflict replay and escalation state for integrated commits.
  - `pr_owner_gate_attempts.json`: Per-PR `owner_gate` attempt and deduplication state.
  - `circuit-open-oahcom_2fchatgpt-session-ops.json`: Circuit-breaker file written when `cso` post-merge deployment fails.
  - `mirror.git`: Local bare mirror accelerating batch replay and topology checks.

### 2. Everyday Commands (No `sudo` Required)
```bash
# 1. Check status of both release train services
systemctl is-active aimba-release-train-turbo.service aimba-release-train-cso.timer

# 2. Tail last 50 lines of turbo logs (verify scripts_sha matches latest main)
journalctl -u aimba-release-train-turbo.service -n 50 --no-pager

# 3. Filter key events from the last 2 hours (batch summary, floor decision, stall reason, owner_gate, breaker)
journalctl -u aimba-release-train-turbo.service --since "2 hours ago" --no-pager \
  | grep -E "cycle_start|cycle_end|staging_batch_summary|batch_floor_decision|owner_gate|main_sync|STALL_CIRCUIT_OPEN"

# 4. Inspect latest chatgpt-session-ops single-PR run logs
journalctl -u aimba-release-train-cso.service -n 50 --no-pager
```

> **Version Activation Note**: `aimba-release-train-turbo.service` runs as a persistent `Type=simple` daemon executing `run_forever()`. After merging fixes to `oahcom/aimba-release-train` `main`, if `scripts_sha=` in logs still shows an older SHA, restart the service per `vm43-ops` procedures so `run_from_main.sh` pulls the new snapshot. **Never hand-edit `/etc/systemd/system/`**; all unit changes must go through `oahcom/vm43-ops` and `apply.sh`.

---

## 5. Core Environment Variables and Practical Impact

Most frequently tuned parameters for production `aimba-release-train-turbo.service` and core modules:

| Environment Variable | Production / Source Default | Purpose & Tuning Impact |
| :--- | :--- | :--- |
| `AIMBA_MAX_COMMITS_PER_BATCH` | Prod `30` | Maximum number of **distinct effective Issues / atomic units** per batch (name retains historical `COMMITS`, while billing uses distinct Issue/atomic-unit slots; aliases `AIMBA_MAX_ISSUES_PER_BATCH`). Higher values raise throughput but enlarge conflict surface and review scope. |
| `AIMBA_HARD_MAX_COMMITS_PER_BATCH` | Default formula `max(effective_max * 4, 120)`, upper cap `1000` (`120` when prod `effective_max=30`) | Absolute physical commit hard cap (`_release_train_attested_replay.py`) preventing a few multi-commit Issues from blowing up batch size; invalid or out-of-range values fail closed. |
| `AIMBA_MIN_ISSUES_PER_BATCH` | Defaults to `AIMBA_MAX_COMMITS_PER_BATCH` when unset and `max_commits > 1` (prod `30`); explicitly set `0` to disable | Minimum batch admission floor (`_release_train_batch_floor.py`), paired with `AIMBA_BATCH_TAIL_DRAIN_SECONDS` (default `300s`). Below the floor and before tail-drain expiry, the train enters `batch_underfilled_waiting` to avoid burning approvals on tiny batches. |
| `AIMBA_MAX_CAP_DEFERRED_REFILL_ROUNDS` | Default `8`, allowed range `[0, 64]` (invalid values fail closed) | Maximum refill rounds pulling candidates from `cap_deferred` after initial replay ejections or already-landed skips (`_release_train_integration_sync.py`), preventing infinite loops. |
| `AIMBA_ISOLATE_UNVERIFIED_INTEGRATED` | Prod `1` | Isolates and skips unverified integrated commits instead of letting one bad commit jam the entire release branch. |
| `AIMBA_DEFER_PHASE0_CI` | Prod `1` | Defers selected Phase 0 checks to speed up batch selection and replay feedback. |
| `AIMBA_OWNER_GATE_MAX_PRS_PER_CYCLE` | Source default `2` (upper cap `50`); prod systemd `10` | Maximum candidate PRs scanned/processed per `owner_gate` cycle (`owner_gate_state.py`), bounding GitHub API rate and cycle latency. |
| `AIMBA_EVAL_PROVIDER` | Prod `gemini_with_chatgpt_fallback` | Owner review execution engine; prefers local Gemini Bridge (`127.0.0.1:3394,3393`) and falls back to ChatGPT when unavailable. |

---

## 6. Common Blocker Logs & Troubleshooting Playbook

When `cycle_end` stalls, diagnose directly by log keywords:

| Log Keyword / Symptom | Meaning | Standard Diagnosis & Remediation |
| :--- | :--- | :--- |
| `[release-train] event=batch_floor_decision reason=empty_batch` (JSON `"batch_admission_reason": "empty_batch"`) alongside `staging_batch_summary` (`cap_deferred > 0, replayed = 0`) | All first-wave commits conflicted or already landed on `main`, leaving zero replayed output (typically followed by `cycle_end` with `action=wait_blocked:ejected_prs` or `action=wait_blocked:owner_rejected`) | 1. Verify `scripts_sha` includes PR `#473` (`7fbf582` or later); older snapshots do not refill from `cap_deferred`.<br>2. If already on the new version and still `empty_batch`, remaining `cap_deferred` candidates are also blocked by ancestor dependencies or file overlap—fix the head conflict first. |
| `action=wait_blocked:ejected_prs` / `atomic_unit_sibling_failed_rollback` | One commit inside an atomic unit failed replay and its sibling commits were safely rolled back together | Check the logged `unit:issue:...` and commit SHAs against `git log --first-parent origin/main` to see if already landed; if not, submit a conflict-reconciliation patch on daily `release/*`. |
| `action=wait_blocked:owner_rejected` | Owner final review explicitly rejected the batch | Read the specific Owner rejection reason in logs (missing evidence, architecture red-line, untested path), land targeted fixes/evidence, and wait for the next cycle rather than force-restarting. |
| `action=backoff_transient:batch_underfilled_waiting` | Net effective Issue count is below `AIMBA_MIN_ISSUES_PER_BATCH`; train is in transient backoff waiting for batch fill | Normal fill wait; inspect `net_issues` / `min` in `batch_floor_decision` and `AIMBA_BATCH_TAIL_DRAIN_SECONDS` (default `300s`). Advances automatically once more PRs merge or tail-drain expires. |
| `blocker_kind=main_sync_blocked` | Reverse-syncing `main` into daily `release/*` hit a real merge conflict or gate failure | Fetch latest `main` and daily `release/YYYY-MM-DD`, resolve semantic conflicts, and merge a fix PR into the release branch. |
| `ALERT [STALL_CIRCUIT_OPEN]` | Same topology fingerprint blocked across consecutive cycles, tripping the stall breaker | Retrying alone cannot self-heal; identify root cause using the blockers above and advance the branch SHA to clear the breaker automatically. |
| `circuit-open-*.json` present (`cso` repo) | Post-merge `so-mcp` deployment failed; single-PR train halted | Inspect `so-mcp` logs and health checks, restore service health, then clear the breaker via `vm43-ops` procedure. |

### Golden Rule for Historical Blocking PRs
When an old integrated commit fails attestation or replay, **check the current heads of `release/YYYY-MM-DD` and `main` first** to confirm whether the change was already superseded or reconciled by later commits. If already resolved at HEAD, apply a reconciliation patch or retroactive attestation at the branch head rather than churning obsolete SHAs.

---

## 7. Production Pitfalls & Non-Negotiable Guardrails (with Source Locations)

All 6 guardrails below come from 2026-12-24 production incident postmortems and must be preserved when modifying these modules:

1. **PRs merged into `release/*` often lack `closingIssuesReferences` — never rely on it alone for Issue quota**
   - **Source modules**: `scripts/ci/_release_train_batch_floor.py` (`extract_item_issue_keys`), `scripts/ci/release_train_issue_binding.py` (`extract_linked_issue_numbers`), `scripts/ci/_release_train_issue_bundle.py`
   - **Observed incident**: With a 30-Issue batch cap, batches were mis-truncated to `prepared=64 -> verified=31 + cap_deferred=33`.
   - **Cause & guardrail**: GitHub reliably populates `closingIssuesReferences` only for PRs targeting the default branch (`main`), often leaving it empty on `release/*`. Issue extraction must also parse PR title/body references while explicitly excluding PR self-references (`#<PR_NUM>`).

2. **Retroactive attested pairs (legacy commit + attestation doc/patch) must bill as 1 slot total**
   - **Source modules**: `scripts/ci/_release_train_batch_floor.py` (`bill_unit_issue_quota`), `scripts/ci/_release_train_attested_replay.py`, `scripts/ci/_release_train_issue_bundle.py`
   - **Cause & guardrail**: Billing issue-less atomic/attested pairs per commit starves normal Issue capacity. Such units must occupy 1 slot total, while physical commit growth is bounded by `AIMBA_HARD_MAX_COMMITS_PER_BATCH` (default formula `max(effective_max * 4, 120)`, cap `1000`, `120` at prod 30 Issues).

3. **Batch quota accounting must stay consistent across all 4 pipeline stages**
   - **Source modules**: `scripts/ci/release_train_selection_replay.py` (`_audit_with_isolation_slot_budget`, initial isolation top-up), `scripts/ci/_release_train_attested_replay.py` (`truncate_prepared_batch`, batch truncation), `scripts/ci/_release_train_integration_sync.py` (`refill_cap_deferred_window`, cap-deferred refill), and `scripts/ci/release_train_selection_replay.py` + `scripts/ci/_release_train_issue_bundle.py` (`partition_top_up_atomic_units`, post-replay failure top-up).
   - **Guardrail**: All four stages must count by "distinct effective Issues / atomic units"; changing only one stage causes upstream/downstream quota skew.

4. **When `cap_deferred` is non-empty, first-wave `replayed=0` must not exit immediately as `empty_batch`**
   - **Source modules**: `scripts/ci/_release_train_integration_sync.py` (`refill_cap_deferred_window`)
   - **Guardrail**: If all first-wave commits conflict or are skipped, the train must refill sequentially from `cap_deferred` while preserving 5-way partition conservation (no candidate dropped), ancestor/file-overlap blocking, and atomic rollback invariants.

5. **Falling back to full `release/*` branch checks on non-contiguous truncation is an intentional safety floor**
   - **Source modules**: `scripts/ci/release_train_selection_replay.py` → `scripts/ci/_release_train_integration_sync.py` (`_resolve_partial_batch_convergence_ref`) → `scripts/ci/release_train_git_utils.py`
   - **Guardrail**: When earlier commits in the prefix are intercepted and the batch range is non-contiguous, falling back to full-branch convergence checks is a fail-closed anti-leak guard and must never be removed to bypass a single blocked commit.

6. **Always gather logs and `git log --first-parent` evidence first — separate scheduler stalls from real code conflicts**
   - **Guardrail**: Never blind-retry from memory, and never hack scheduler guardrails to paper over genuine business-code conflicts.

---

## 8. Operational Red-Lines (Strictly Prohibited)

1. **Never bypass branch protection**: Never force-push `refs/heads/main`, never permanently disable `lock_branch` outside authorized workflows, and never skip CI or Owner gates.
2. **Never hand-edit production systemd units**: Always update `oahcom/vm43-ops` and apply via `apply.sh`.
3. **Never run global `gh auth switch` on `vm-43-ubuntu`**: Multiple services share the default `gh` auth context; when elevated permissions are needed, inject `GH_TOKEN` only within a single command subshell.

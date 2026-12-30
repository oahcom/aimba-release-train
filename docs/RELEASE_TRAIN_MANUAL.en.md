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

> **[Mandatory Rule — Task Expansion for Unpromoted Legacy Commits]** Always prioritize promoting legacy commits first (barring explicit force majeure). **If a developer or agent wants to promote their own PR to `main` while unpromoted legacy commits remain on `release/YYYY-MM-DD`, their task scope MUST automatically expand to "promote the legacy commits + promote their own commit"** — they MUST first (or jointly) triage, unblock, and promote the backlogged legacy commits rather than pushing only their own PR while leaving legacy commits behind.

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
  - Approved PRs are merged by `_release_train_auto_merge.maybe_auto_squash_merge` / `apply_auto_squash_merge_for_action` (controlled by `AIMBA_OWNER_GATE_AUTO_SQUASH_MERGE`, default enabled), which re-verifies live PR state and review evidence and coordinates with Phase 2 ref pushes via the narrow `<lock_file>.ref-update.lock` cross-process mutex (skipping non-blockingly with `skip_reason=ref_update_lock_busy` when busy) before running `--squash --match-head-commit <head_sha>` while preserving full `%B` commit bodies into daily `release/YYYY-MM-DD`.
  - **Long-cycle `owner-gate-bg` anti-starvation keep-alive (Issue #487)**: while a long-running `release_train.py` cycle is scanning, awaiting final review, or bisecting, `_release_train_turbo_lifecycle.run_owner_gate_bg_loop` periodically runs single-flight, non-reentrant `owner_gate` passes every `AIMBA_OWNER_GATE_BG_INTERVAL_SECONDS` (default `90.0s`, using a lock-free non-blocking `os.pipe()` self-pipe + `selectors` for immediate signal-safe wake-up and atomic `cycle_gen` cross-cycle handoff, bounded by `AIMBA_OWNER_GATE_BG_LOOP_ENABLED` and `AIMBA_OWNER_GATE_BG_MAX_RUNS_PER_CYCLE`) and logs `[turbo] event=owner_gate_bg_tick` so ready PRs are not starved; during non-conflict `main_sync_wait_mode=waiting`, read-only evaluation (`auto_squash_merge=False`) is allowed while permanent conflicts remain fail-closed.
  - **Idempotent stale failed `pr-gate.yml` auto-rerun (Issue #487)**: when a trusted Owner receipt or a `verify_review_evidence`-validated 2/2 Review Evidence comment (fail-closed if no valid `session_verifier` is available) arrives after a failed `pr-gate.yml` run (`evidence_anchor_ts = max(receipt.created_at, latest_valid_review_evidence_created_at)`), `_release_train_auto_merge_helpers.run_stale_pr_gate_rerun` idempotently triggers `gh run rerun <run_id> --failed` and persists `(repo, pr_number, head_sha, workflow_run_id)` counts and UTC anchor timestamps in `pr_owner_gate_attempts.json` with bounded pruning (30-day TTL, max 500 entries, controlled by `AIMBA_OWNER_GATE_STALE_RERUN_ENABLED` and `AIMBA_OWNER_GATE_STALE_RERUN_MAX_PER_HEAD`; transient API errors do not consume quota and forged comments never advance the anchor).
  - On rejection, `owner_rejection.py` (`parse_rejection_scope`, `isolate_and_replay_remaining_prs`, `notify_rejected_integrated_prs`, `DEFAULT_MAX_OWNER_REJECT_ROUNDS = 3`) parses rejected PR scope, isolates and replays remaining commits, and posts traceable rejection comments back to the PRs.
  - `owner_gate_state.py` manages `pr_owner_gate_attempts.json` under file locks (`try_reserve_attempt_with_lock`, `mark_attempt_outcome_with_lock`, `release_reserved_attempt_on_transient_error_with_lock`) to deduplicate per `(PR, head_sha)` attempts and bound concurrency (`AIMBA_OWNER_GATE_MAX_CONCURRENT_PRS`, `AIMBA_OWNER_GATE_MAX_IN_FLIGHT_DISPATCHES`, `AIMBA_OWNER_GATE_STALE_ATTEMPT_TTL_SECONDS`). Transient failures release the reservation cleanly; explicit retry commands or labels allow controlled re-dispatch.

### 3.2 Daily Release Branch Lifecycle & Watchdog
- **Core modules**: `scripts/ci/release_train_main_sync.py`, `scripts/ci/release_train_turbo.py`, `scripts/ci/_release_train_turbo_lifecycle.py`, `scripts/ci/_release_train_turbo_helpers.py`, `scripts/ci/_release_train_integration_sync.py`, `scripts/ci/release_train_locking.py`, `scripts/ci/release_train_github.py`.
- **`main` reverse-sync (`main_sync`)**:
  - `release_train_main_sync.sync_main_to_active_release` checks whether `main` contains commits not yet present on the active daily `release/YYYY-MM-DD` branch, creating or reusing a trusted `sync/main-to-release-YYYY-MM-DD` PR labeled `sync-main-to-release` (`is_trusted_sync_pr_for_main` verifies commit author trust). On merge conflicts, `default_ai_conflict_resolver` can attempt path-validated conflict resolution; unresolvable conflicts surface as `blocker_kind=main_sync_blocked`.
  - **Zero-diff back-sync PR workflow boundary & Phase 0 strict allowlist skip (Issue #485)**: Trilingual and issue-link gate exemptions for zero-diff back-sync PRs belong to the target repository's CI workflow rather than synthetic report generators inside the release train. On the train side, `scripts/ci/release_train_integration.py` and `scripts/ci/release_train_selection.py` preserve Phase 0 `trusted_main_sync_commit:structural_skip` strictly when the repo profile (such as `scripts/ci/config/repo-profiles/oahcom__AiMemoryBrainArchitecture.json`) enables `sync_pr_compliance`, the commit is single-parent, carries a unique valid `Synced-Main-SHA` ancestor of `main_sha`, has a trusted GitHub REST author/committer (`is_rest_commit_json_trusted`), and modifies zero files or only whitelisted historical audit paths (preventing false `release-ejected` classifications; any extra file fails closed to standard verification).
- **Post-midnight CST rollover retarget (`rollover_retarget`)**:
  - `_release_train_turbo_lifecycle.current_cst_date` anchors the active daily branch to CST. Once the date rolls over, `_release_train_turbo_helpers.run_pre_cycle_governance_hooks` runs `_release_train_integration_sync.retarget_rollover_open_prs` even while `main_sync` is in its normal waiting state (`main_sync_wait_mode=waiting`), skipping only on permanent `main_sync` failures and keeping `owner_gate` gated until `main_sync` completes.
  - Discovery via `discover_older_release_bases_with_prs` (backed by `list_open_prs_for_diagnostics`) **scans only older `release/*` branches that actually have open PRs**, avoiding full scans of empty historical branches and returning `status=no_open_prs checked_bases=0` immediately when none exist. Retargeting proceeds only when `ahead_by == 0` and `compare_status in {"identical", "behind"}`; otherwise it fails closed and emits `rollover_retarget_refused` with `open_pr_numbers`.
  - Controlled by `AIMBA_ROLLOVER_RETARGET_ENABLED` (default `1`; set `0` to skip with `status=disabled_by_env`), `AIMBA_ROLLOVER_RETARGET_MAX_PRS` (default `20`, valid range `[1, 100]`; excess PRs carry over to the next cycle with `truncated_count` logged), and `AIMBA_ROLLOVER_RETARGET_COMMENT_ENABLED` (default `1`). When commenting is enabled, each retargeted PR receives an idempotent audit comment marked `<!-- aimba-rollover-retarget: old_base=<old> new_base=<new> -->` (comment API failures warn and increment `comment_failed` without failing the retarget), noting that the existing `head_sha`, Owner Gate receipts, and `AIMBA_REVIEW_EVIDENCE` remain valid with no re-review required.
- **Release branch protection reconciliation & `main` lock watchdog**:
  - `_release_train_turbo_helpers.run_pre_cycle_governance_hooks` reconciles daily release branch protection before each cycle when `reconcile_daily_release_branches` is enabled, emitting `release_protection_reconciled`.
  - `release_train.ensure_branch_locks` → `release_train_locking._ensure_branch_locks_impl` works with `release_train_github.GitHubCLI.get_branch_protection` and Profile flags `watchdog_enabled` / `lock_main`: it fails closed if `watchdog_enabled` is `false`, otherwise keeps `main` locked and protected while honoring active Phase 2 transaction checkpoints (`recover_phase2_checkpoint`).

### 3.3 Batch Promotion & Conflict Self-Healing Pipeline (Phase 0 → Staging Replay → Final Review → Bisect Isolation → Phase 2 Fast-Forward)
- **Core modules**: `scripts/ci/release_train.py`, `scripts/ci/release_train_stages.py`, `scripts/ci/release_train_selection.py`, `scripts/ci/release_train_selection_replay.py`, `scripts/ci/_release_train_batch_floor.py`, `scripts/ci/_release_train_attested_replay.py`, `scripts/ci/_release_train_integration_sync.py`, `scripts/ci/_release_train_combine_commit.py`, `scripts/ci/_release_train_conflict_reconciliation.py`, `scripts/ci/_release_train_issue_bundle.py`, `scripts/ci/release_train_issue_binding.py`, `scripts/ci/_release_train_integrated_conflict_guard.py`, `scripts/ci/release_train_convergence.py`, `scripts/ci/release_train_convergence_runner.py`, `scripts/ci/release_train_promotion_isolation.py`, `scripts/ci/release_train_promotion_split.py`, `scripts/ci/release_train_phase2.py`, `scripts/ci/release_train_issue_close.py`, `scripts/ci/release_train_issue_bounce_back.py`.
- **End-to-end data flow**:
  1. **Phase 0 preflight & unverified commit isolation**: `release_train.run_release_train` invokes `release_train_stages.stage_preflight_and_branch` and `prepare_staging_workspace` to set up an isolated staging workspace; `release_train_selection.audit_and_replay_integration_branch` and `release_train_selection_replay._audit_with_isolation_slot_budget` audit integrated commits ahead of `main`. With `AIMBA_ISOLATE_UNVERIFIED_INTEGRATED=1`, unverified commits are isolated and skipped so one bad commit does not stall valid peers.
  2. **Issue / atomic-unit binding & physical hard cap**: `release_train_issue_binding.extract_linked_issue_numbers` extracts linked Issues from PR metadata, title, and body (excluding PR self-references); `_release_train_issue_bundle.build_unified_atomic_units` groups same-Issue commits and legacy-commit + attestation-patch pairs into atomic units; `_release_train_attested_replay.prepare_staging_attested_batch` truncates by distinct Issue/unit slots while capping physical commits via `AIMBA_HARD_MAX_COMMITS_PER_BATCH`.
  3. **Batch floor, tail drain & Plan Z unified streaming top-up engine**:
     - `_release_train_batch_floor.py` (`count_net_effective_issues`, `bill_unit_issue_quota`, `resolve_min_commits`, `resolve_tail_drain_seconds`, `_check_bypass`) evaluates `AIMBA_MIN_ISSUES_PER_BATCH` and `AIMBA_BATCH_TAIL_DRAIN_SECONDS`; when below the floor and bypass criteria are not met (quiet window not yet elapsed, no commit-level blockers, or unscanned prefix commits remain), it emits `batch_floor_decision` and pauses as `batch_underfilled_waiting`; unmerged open PRs targeting `release/*` no longer suppress bypass release.
     - When first-wave replay ejects conflicts or skips already-landed commits, the Plan Z unified streaming wave engine `_release_train_integration_sync._stream_top_up_waves` drains `carry_over` and scans remaining `pending` candidates until quota is met or exhausted; the shared replay loop `_release_train_combine_commit._run_replay_pass` (wrapped by `release_train_git_utils._run_replay_pass` across Pass 1 and convergence-isolation Pass 2) preserves `Aimba-Combine-With-Commit` combine/fold parity, while `_release_train_conflict_reconciliation.partition_convergence_conflicts` partitions incremental convergence conflicts with combined-bundle closure (Fail-Closed).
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
   - **When to use**: Run zero-side-effect pre-review validation (`prompt-check`) before dispatching reviewers, and after independent blind review (`Builder != R1 != R2`) run `submit` (default dry-run; pass `--apply` to record/verify receipts via `svc-gemini-receipts`, escape `-->` via `render_review_evidence_marker`, locally self-verify, and idempotently publish `AIMBA_REVIEW_EVIDENCE` — never hand-craft). Legacy no-subcommand invocation remains fully backward-compatible.
   - **Subcommands & key flags**:
     - `prompt-check`: `--repo`, `--pr` (required); optional `--head-sha`, `--pr-body-file`, `--prompt-file` (repeatable), `--repo-dir`, `--commit-message-file`, `--worker-session`, `--reviewer-1`, `--reviewer-2`, `--review-provider`, `--reviewer-1-provider`, `--reviewer-2-provider`, `--json`. Performs zero-side-effect validation of canonical `worker_session` naming, `Aimba-Combine-With-Commit`/`Aimba-Attests-Commit` parity, static PR-body hazards (such as brace path expansion and unclosed HTML comments), and optional target-repo preflight.
     - `submit`: `--repo`, `--pr`, `--worker-session`, `--reviewer-1`, `--reviewer-2`, `--reviewer-1-account`, `--reviewer-2-account` (required); optional `--head-sha`, `--repo-dir`, `--reviewer-1-prompt-file`, `--reviewer-1-reply-file`, `--reviewer-2-prompt-file`, `--reviewer-2-reply-file`, `--review-provider`, `--reviewer-1-provider`, `--reviewer-2-provider`, `--pr-body-file`, `--commit-message-file`, `--combine-with-commit`, `--integration-commit-sha`, `--session-db`, `--apply`, `--add-ready-label`, `--skip-record-receipt`, `--force-repost`, `--json`. Defaults to dry-run with zero GitHub/SQLite writes; `--apply` records/verifies receipts, runs local `verify_review_evidence`, posts idempotently per `head_sha`, and supports half-success label resume.
     - Legacy no-subcommand mode: `--repo`, `--pr`, `--worker-session`, `--reviewer-1`, `--reviewer-2` (required); optional `--head-sha`, `--review-provider`, `--reviewer-1-provider`, `--reviewer-2-provider`, `--session-db`, `--supersedes-commit`, `--combine-with-commit`, `--integration-commit-sha`, `--dry-run`, `--json`.
   - **Example (copy-paste ready: run `prompt-check` first, then `submit` in default dry-run, and append `--apply --add-ready-label` to publish)**:
     ```bash
     # Step 1: Zero-side-effect pre-review check (PR body, trailers, worker ID, prompt bindings)
     python3 scripts/ci/publish_review_evidence.py prompt-check \
       --repo oahcom/AiMemoryBrainArchitecture \
       --pr 4860 \
       --worker-session "gemini-worker-4860" \
       --json

     # Step 2: Submit after 2/2 review (default dry-run; append --apply --add-ready-label to publish)
     python3 scripts/ci/publish_review_evidence.py submit \
       --repo oahcom/AiMemoryBrainArchitecture \
       --pr 4860 \
       --worker-session "gemini-worker-4860" \
       --reviewer-1 "gemini-r1-4860" \
       --reviewer-2 "gemini-r2-4860" \
       --reviewer-1-account "acct-r1" \
       --reviewer-2-account "acct-r2" \
       --review-provider gemini \
       --reviewer-1-prompt-file /tmp/r1_prompt.txt \
       --reviewer-1-reply-file /tmp/r1_reply.txt \
       --reviewer-2-prompt-file /tmp/r2_prompt.txt \
       --reviewer-2-reply-file /tmp/r2_reply.txt \
       --json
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
- **Fetch & immutable snapshot entrypoint**: `/opt/aimba-release-train/run_from_main.sh` (on startup, sparse-fetches `scripts/ci`, `scripts/ops`, `prompts`, and `14-ai-development/prompts` from `oahcom/aimba-release-train` `main` into cache `/var/lib/aimba-release-train/main-scripts`, materializes an immutable snapshot under `/var/lib/aimba-release-train/main-scripts-snapshots/<HEAD_SHA>`, and executes from that snapshot to prevent mid-run overwrite).
- **Host login MOTD entry**: This manual's entry is integrated into the `vm43` login MOTD `/etc/update-motd.d/99-ops-guide` (managed by `oahcom/vm43-ops` via `motd/99-ops-guide` and `docs/OPS_GUIDE.md`, deployed via `/opt/prod-repos/vm43-ops/apply.sh`), showing both the local path and GitHub URL directly upon login.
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

> **Version Activation Note**: `aimba-release-train-turbo.service` runs as a persistent `Type=simple` daemon executing `run_forever()`. After merging fixes to `oahcom/aimba-release-train` `main`, if `scripts_sha=` in logs still shows an older SHA, run the allowlisted entrypoint `sudo /usr/local/sbin/svc-deploy aimba-release-train-turbo`: in `restart_snapshot` mode, it acquires `/run/lock/aimba-release-train-mode.lock`, verifies conflicting timer/service units (`aimba-release-train.timer`, `aimba-release-train.service`) are `inactive`/`failed` and `turbo` is `active`/`activating`/`failed`, resolves target `origin/main` SHA, restarts the service so `run_from_main.sh` fetches and materializes the new snapshot, then enforces a `30s` new-`MainPID` stability check plus `aimba_turbo_deploy_gate.py` hygiene and `expected_scripts_sha` telemetry verification (`rollback-1`/`rollback-2` are unsupported; revert on GitHub `main` and re-run). **Never hand-edit `/etc/systemd/system/`**; all unit changes must go through `oahcom/vm43-ops` and `/opt/prod-repos/vm43-ops/apply.sh`.

---

## 5. Core Environment Variables and Practical Impact

Most frequently tuned parameters for production `aimba-release-train-turbo.service` and core modules:

| Environment Variable | Production / Source Default | Purpose & Tuning Impact |
| :--- | :--- | :--- |
| `AIMBA_MAX_COMMITS_PER_BATCH` | Prod `50` | Maximum number of **distinct effective Issues / atomic units** per batch (name retains historical `COMMITS`, while billing uses distinct Issue/atomic-unit slots; aliases `AIMBA_MAX_ISSUES_PER_BATCH`). Higher values raise throughput but enlarge conflict surface and review scope. |
| `AIMBA_HARD_MAX_COMMITS_PER_BATCH` | Default formula `max(effective_max * 4, 120)`, upper cap `1000` (`200` when prod `effective_max=50`) | Absolute physical commit hard cap (`_release_train_attested_replay.py`) preventing a few multi-commit Issues from blowing up batch size; invalid or out-of-range values fail closed. |
| `AIMBA_MIN_ISSUES_PER_BATCH` | Defaults to `AIMBA_MAX_COMMITS_PER_BATCH` when unset and `max_commits > 1` (prod `50`); explicitly set `0` to disable | Minimum batch admission floor (`_release_train_batch_floor.py`), paired with `AIMBA_BATCH_TAIL_DRAIN_SECONDS` (default `300s`). Below the floor and before tail-drain expiry, the train enters `batch_underfilled_waiting`; unmerged open PRs targeting `release/*` no longer suppress floor release. |
| `AIMBA_MAX_CAP_DEFERRED_REFILL_ROUNDS` | **Deprecated / Removed (Issue #477)** | Removed and ignored since the Plan Z unified streaming top-up engine (`_release_train_integration_sync._stream_top_up_waves`) landed; if still set, `_stream_top_up_waves` logs `WARNING: AIMBA_MAX_CAP_DEFERRED_REFILL_ROUNDS is removed (Issue #477) and ignored` to stderr. |
| `AIMBA_ISOLATE_UNVERIFIED_INTEGRATED` | Prod `1` | Isolates and skips unverified integrated commits instead of letting one bad commit jam the entire release branch. |
| `AIMBA_DEFER_PHASE0_CI` | Prod `1` | Defers selected Phase 0 checks to speed up batch selection and replay feedback. |
| `AIMBA_OWNER_GATE_MAX_PRS_PER_CYCLE` | Source default `2` (upper cap `50`); prod systemd `10` | Maximum candidate PRs scanned/processed per `owner_gate` cycle (`owner_gate_state.py`), bounding GitHub API rate and cycle latency. |
| `AIMBA_OWNER_GATE_BG_LOOP_ENABLED` | Default `1` (`0`/`false`/`no`/`off` disables; invalid values fail closed to disabled with stderr `WARNING`) | Enables periodic `owner-gate-bg` keep-alive ticks during long cycles (`_release_train_turbo_lifecycle.py`); disabling reverts to single-shot per cycle. |
| `AIMBA_OWNER_GATE_BG_INTERVAL_SECONDS` | Default `90.0` (range `[15.0, 1800.0]`) | Lock-free self-pipe `selectors` interval in seconds between `owner-gate-bg` keep-alive ticks; wakes immediately on stop, cycle completion, or cross-cycle handoff. |
| `AIMBA_OWNER_GATE_BG_MAX_RUNS_PER_CYCLE` | Default `40` (range `[1, 200]`) | Maximum `owner-gate-bg` keep-alive ticks per single long cycle, bounding GitHub API volume. |
| `AIMBA_OWNER_GATE_STALE_RERUN_ENABLED` | Default `1` (`0`/`false`/`no`/`off` disables; invalid values fail closed to disabled with stderr `WARNING`) | Enables idempotent automatic rerun of failed `pr-gate.yml` runs predating the latest valid receipt or 2/2 Review Evidence (`_release_train_auto_merge_helpers.py`); setting `0` disables all automatic `pr-gate.yml` reruns. |
| `AIMBA_OWNER_GATE_STALE_RERUN_MAX_PER_HEAD` | Default `2` (range `[1, 5]`) | Maximum automatic stale-check reruns per `(repo, pr_number, head_sha)`; stops and logs `stale_check_rerun_cap_reached` once exhausted. |
| `AIMBA_EVAL_PROVIDER` | Prod `gemini_with_chatgpt_fallback` | Owner review execution engine; prefers local Gemini Bridge (`127.0.0.1:3394,3393`) and falls back to ChatGPT when unavailable. |
| `AIMBA_ROLLOVER_RETARGET_ENABLED` | Source default `1` (kill switch: `0`/`false`) | Master toggle for post-midnight CST rollover retargeting (`retarget_rollover_open_prs`); `0` skips scanning and logs `status=disabled_by_env`, invalid values fail closed to disabled. |
| `AIMBA_ROLLOVER_RETARGET_MAX_PRS` | Source default `20` (valid range `[1, 100]`) | Upper bound on open PRs retargeted per `rollover_retarget` invocation to prevent GitHub Actions queue bursts; overflow PRs defer to the next cycle (`truncated_count` logged), out-of-range or invalid values fail closed. |
| `AIMBA_ROLLOVER_RETARGET_COMMENT_ENABLED` | Source default `1` (toggle off: `0`/`false`) | Controls whether retargeted PRs receive an audit comment with the `<!-- aimba-rollover-retarget: ... -->` marker; comment API failures warn and record `comment_failed` without failing the retarget. |
| `AIMBA_EVIDENCE_CLI_SUBPROCESS_TIMEOUT_S` | Int default `60` (range `[5, 300]`) | Per-call timeout in seconds for `git`/`gh`/`svc-gemini-receipts` subprocesses invoked by `publish_review_evidence.py` `prompt-check`/`submit` (`release_train_evidence_cli.py`); out-of-range values fail closed. |
| `AIMBA_EVIDENCE_CLI_GH_MAX_RETRIES` | Int default `3` (range `[0, 5]`, `0` disables retries) | Maximum retry attempts on transient `gh` failures (502/503/timeout) in the evidence CLI (reuses `gh_transient_retry.py`). |
| `AIMBA_EVIDENCE_CLI_RECEIPT_CMD` | Default `/usr/local/sbin/svc-gemini-receipts` (non-empty absolute path) | Executable path invoked by `submit` to record and verify Gemini receipts; empty or relative paths fail closed. |
| `AIMBA_EVIDENCE_CLI_USE_SUDO` | Bool default `1` (valid: `0`/`1`/`false`/`true`) | Controls whether the evidence CLI prefixes `AIMBA_EVIDENCE_CLI_RECEIPT_CMD` with `sudo -n` (prod `1` for least-privilege bridge; `0`/`false` for isolated local tests; invalid values fail closed). |
| `AIMBA_EVIDENCE_CLI_ENABLE_TARGET_PREFLIGHT` | Bool default `1` (valid: `0`/`1`/`false`/`true`) | Controls whether the evidence CLI runs target-repo local cross-checks (`check_release_boarding_preflight.py` and `check_pr_body_path_claims.py`); set `0`/`false` for immediate rollback (invalid values fail closed). |
| `AIMBA_EVIDENCE_CLI_MAX_COMMENT_BYTES` | Int default `65536` (range `[4096, 262144]`) | Maximum UTF-8 byte length of the rendered `AIMBA_REVIEW_EVIDENCE` comment produced by `submit`; oversized comments or out-of-range values fail closed. |
| `AIMBA_VERDICT_RELAX_HYPHEN_TECH_TERMS` | Default `1` (`0`/`1` only; invalid values raise `ValueError`) | Controls whether `parse_strict_final_verdict` exempts narrowly whitelisted tech phrases (`owner-reject-isolation`, `owner-reject isolation`, `zero/no owner-reject marker(s)`, excluding bare `owner-reject`/`owner-rejected`) while keeping all other hyphenated reject terms and explicit verdict/multi-verdict spoofing attacks fail-closed; set `0` to revert to legacy lexical matching. |

---

## 6. Common Blocker Logs & Troubleshooting Playbook

When `cycle_end` stalls, diagnose directly by log keywords:

| Log Keyword / Symptom | Meaning | Standard Diagnosis & Remediation |
| :--- | :--- | :--- |
| `[release-train] event=batch_floor_decision reason=empty_batch` (JSON `"batch_admission_reason": "empty_batch"`) alongside `staging_batch_summary` (`cap_deferred > 0, replayed = 0`) | All first-wave commits conflicted or already landed on `main`, leaving zero replayed output (typically followed by `cycle_end` with `action=wait_blocked:ejected_prs` or `action=wait_blocked:owner_rejected`) | 1. Verify `scripts_sha` includes PR `#473` (`7fbf582` or later); older snapshots do not refill from `cap_deferred`.<br>2. If already on the new version and still `empty_batch`, remaining `cap_deferred` candidates are also blocked by ancestor dependencies or file overlap—fix the head conflict first. |
| `action=wait_blocked:ejected_prs` / `atomic_unit_sibling_failed_rollback` | One commit inside an atomic unit failed replay and its sibling commits were safely rolled back together | Check the logged `unit:issue:...` and commit SHAs against `git log --first-parent origin/main` to see if already landed; if not, submit a conflict-reconciliation patch on daily `release/*`. |
| `action=wait_blocked:owner_rejected` | Owner final review explicitly rejected the batch | Read the specific Owner rejection reason in logs (missing evidence, architecture red-line, untested path), land targeted fixes/evidence, and wait for the next cycle rather than force-restarting. |
| `action=backoff_transient:batch_underfilled_waiting` | Net effective Issue count is below `AIMBA_MIN_ISSUES_PER_BATCH`, and neither the `tail_drain` quiet window nor commit-level blocker exhaustion has been met (or unscanned prefix commits remain; unmerged open PRs no longer suppress release) | Inspect `net_issues` / `min` and `quiet_elapsed_seconds` in `batch_floor_decision`; promotion proceeds automatically once the threshold or `AIMBA_BATCH_TAIL_DRAIN_SECONDS` quiet window is reached. |
| `blocker_kind=main_sync_blocked` | Reverse-syncing `main` into daily `release/*` (`sync/main-to-release-*` PR) is blocked; distinguish two root causes:<br>1. **Real git merge conflict**<br>2. **Zero-diff back-sync PR blocked by target-repo trilingual/issue CI gates** (exemption belongs to target-repo workflow; once merged into `release/*`, Phase 0 preserves `trusted_main_sync_commit:structural_skip` so zero-diff/allowlisted sync commits are not misclassified as `release-ejected`) | 1. **Real conflict**: fetch latest `main` and daily `release/YYYY-MM-DD`, resolve semantic conflicts, and merge a fix PR into the release branch.<br>2. **Target-repo CI gate block**: verify the target repository's CI workflow exempts trusted `sync/main-to-release-*` PRs from trilingual/issue-link gates, then let `turbo` auto-merge once CI is green (**never use `--admin`**). |
| `rollover_retarget_refused` | An older `release/YYYY-MM-DD` branch with open PRs has commits absent from today's branch (`ahead_by > 0` or non-ancestor `compare_status`); train refused retargeting fail-closed | Inspect `old_base`, `new_base`, `ahead_by`, and `open_pr_numbers` in logs: verify whether the old branch's commits belong on today's branch or `main`, reconcile first, then let the train retarget automatically without bypassing ancestry checks. |
| `ALERT [STALL_CIRCUIT_OPEN]` | Same topology fingerprint blocked across consecutive cycles, tripping the stall breaker | Retrying alone cannot self-heal; identify root cause using the blockers above and advance the branch SHA to clear the breaker automatically. |
| `[turbo] event=owner_gate_bg_tick` | Background `owner-gate-bg` keep-alive completed a tick during a long cycle, reporting `branch`, `tick_index`, `auto_merged`, and `stale_reruns` | Normal anti-starvation telemetry; if consecutive ticks report `auto_merged=0` despite open ready PRs, inspect PR check states, receipt signatures, or whether `main_sync_wait_mode` is in read-only wait mode. |
| `skip_reason=ref_update_lock_busy` | Background `owner-gate-bg` skipped an auto squash-merge non-blockingly because Phase 2 held `<lock_file>.ref-update.lock` during a `main`/`release/*` ref push | Normal cross-process ref-update mutex protection; once Phase 2 finishes `git push` and releases the narrow lock, the next `owner-gate-bg` tick retries automatically. |
| `event=stale_check_rerun` / `event=stale_check_rerun_cap_reached` | A failed `pr-gate.yml` predated the latest valid receipt or 2/2 Review Evidence and was idempotently rerun, or the per-head cap (`AIMBA_OWNER_GATE_STALE_RERUN_MAX_PER_HEAD`) was reached | `stale_check_rerun` is normal self-healing—wait for green checks to auto-merge on the next tick; `stale_check_rerun_cap_reached` indicates repeated real failures on the same `head_sha`, requiring inspection of the actual `pr-gate.yml` failure logs. |
| `circuit-open-*.json` present (`cso` repo) | Post-merge `so-mcp` deployment failed; single-PR train halted | Inspect `so-mcp` logs and health checks, restore service health, then clear the breaker via `vm43-ops` procedure. |

### Golden Rules for Historical Blocking PRs

1. **[Mandatory Priority] Always prioritize promoting legacy commits first (barring force majeure)**: Whenever the active `release/YYYY-MM-DD` branch still holds unpromoted historical commits (including ejected, conflicting, unverified, or atomic-unit rolled-back legacy PRs), all operators and agents **MUST treat triaging, attesting, reconciling, and promoting legacy commits to `main` as the highest priority**; **if a developer or agent wants to promote their own PR while unpromoted legacy commits remain on `release/YYYY-MM-DD`, their task scope MUST automatically expand to "promote the legacy commits + promote their own commit"**, and they MUST NOT bypass backlogged legacy commits to push only their own new changes. Temporary preemption is allowed only under **explicit force majeure** (e.g., production P0 emergency hotfixes, root-cause CI/release-train fixes that directly unblock legacy promotion, or hard external permission/branch-lock blocks awaiting human intervention), must be recorded with rationale, and must return immediately to legacy commit promotion once cleared.
2. **Converge at the latest branch heads instead of churning obsolete SHAs**: When an old integrated commit fails attestation or replay, **check the current heads of `release/YYYY-MM-DD` and `main` first** to confirm whether the change was already superseded or reconciled by later commits. If already resolved at HEAD, apply a reconciliation patch or retroactive attestation at the branch head rather than churning obsolete SHAs.

---

## 7. Production Pitfalls & Non-Negotiable Guardrails (with Source Locations)

All 10 guardrails below come from 2026-12-24 through 2026-12-25 production incident postmortems and live operations, and must be preserved when modifying these modules or operating the train:

1. **PRs merged into `release/*` often lack `closingIssuesReferences` — never rely on it alone for Issue quota**
   - **Source modules**: `scripts/ci/_release_train_batch_floor.py` (`extract_item_issue_keys`), `scripts/ci/release_train_issue_binding.py` (`extract_linked_issue_numbers`), `scripts/ci/_release_train_issue_bundle.py`
   - **Observed incident**: With a 30-Issue batch cap, batches were mis-truncated to `prepared=64 -> verified=31 + cap_deferred=33`.
   - **Cause & guardrail**: GitHub reliably populates `closingIssuesReferences` only for PRs targeting the default branch (`main`), often leaving it empty on `release/*`. Issue extraction must also parse PR title/body references while explicitly excluding PR self-references (`#<PR_NUM>`).

2. **Retroactive attested pairs (legacy commit + attestation doc/patch) must bill as 1 slot total**
   - **Source modules**: `scripts/ci/_release_train_batch_floor.py` (`bill_unit_issue_quota`), `scripts/ci/_release_train_attested_replay.py`, `scripts/ci/_release_train_issue_bundle.py`
   - **Cause & guardrail**: Billing issue-less atomic/attested pairs per commit starves normal Issue capacity. Such units must occupy 1 slot total, while physical commit growth is bounded by `AIMBA_HARD_MAX_COMMITS_PER_BATCH` (default formula `max(effective_max * 4, 120)`, cap `1000`, `200` at prod 50 Issues).

3. **Batch quota accounting must stay consistent across initial audit, truncation, and Plan Z streaming top-up**
   - **Source modules**: `scripts/ci/release_train_selection_replay.py` (`_audit_with_isolation_slot_budget`, initial isolation top-up), `scripts/ci/_release_train_attested_replay.py` (`truncate_prepared_batch`, batch truncation), `scripts/ci/_release_train_integration_sync.py` (`_stream_top_up_waves`, Plan Z unified streaming wave top-up engine), and `scripts/ci/_release_train_combine_commit.py` (`_run_replay_pass`, shared Pass 1/Pass 2 replay loop).
   - **Guardrail**: Every stage must count by "distinct effective Issues / atomic units"; changing only one stage causes upstream/downstream quota skew.

4. **When `cap_deferred` / `pending` candidates remain, first-wave `replayed=0` must not exit immediately as `empty_batch`**
   - **Source modules**: `scripts/ci/_release_train_integration_sync.py` (`_stream_top_up_waves`), `scripts/ci/_release_train_conflict_reconciliation.py` (`partition_convergence_conflicts`)
   - **Guardrail**: If all first-wave commits conflict or are skipped, `_stream_top_up_waves` must drain `carry_over` and stream subsequent `pending` candidates sequentially while preserving 5-way partition conservation (no candidate dropped), combined-bundle closure partitioning (`partition_convergence_conflicts`), ancestor/file-overlap blocking, and atomic rollback invariants.

5. **Falling back to full `release/*` branch checks on non-contiguous truncation is an intentional safety floor**
   - **Source modules**: `scripts/ci/release_train_selection_replay.py` → `scripts/ci/_release_train_integration_sync.py` (`_resolve_partial_batch_convergence_ref`) → `scripts/ci/release_train_git_utils.py`
   - **Guardrail**: When earlier commits in the prefix are intercepted and the batch range is non-contiguous, falling back to full-branch convergence checks is a fail-closed anti-leak guard and must never be removed to bypass a single blocked commit.

6. **Always gather logs and `git log --first-parent` evidence first — separate scheduler stalls from real code conflicts**
   - **Guardrail**: Never blind-retry from memory, and never hack scheduler guardrails to paper over genuine business-code conflicts.

7. **`Aimba-Combine-With-Commit` conflict/ejection convergence loop & receipt formatting rules**
   - **Source modules**: `scripts/ci/_release_train_combine_commit.py`, `scripts/ci/publish_review_evidence.py`, `scripts/ci/release_train_common.py` (`parse_strict_final_verdict`), `oahcom/vm43-ops` `bin/svc-gemini-receipts`
   - **Guardrail**:
     - Both the PR body and commit message `%B` (subject+body) must carry byte-for-byte matching `Aimba-Combine-With-Commit: <40-hex>` trailers (disallowed in commit subject; bounded to `MAX_COMBINE_UNIT_COMMITS - 1 = 5` target commits per unit).
     - Schema V2 `AIMBA_REVIEW_EVIDENCE` must pair `combine_with_commits` with `verified_pr_body_sha256`.
     - Use `publish_review_evidence.py prompt-check` and `submit` as the canonical path for preflight, receipt recording/verification (invoking `svc-gemini-receipts` with `reviewer_slot` `"reviewer_1"`/`"reviewer_2"`), HTML `-->` escaping, and per-`head_sha` idempotent publishing; review replies must still end with a standalone `FINAL_VERDICT: APPROVE` line (no trailing explanation text; standalone hyphenated tech terms such as `Owner-Reject Isolation` are narrowly exempted and can be rolled back via `AIMBA_VERDICT_RELAX_HYPHEN_TECH_TERMS=0`).

8. **Blocking/isolation labels and Owner rejection isolation semantics are not interchangeable**
   - **Source modules**: `scripts/ci/owner_rejection.py`, `scripts/ci/release_train_common.py` (`owner_reject_isolation_comment_state`), `scripts/ci/_release_train_attestation_helpers.py` (`_has_hard_non_convergeable_label`), `scripts/ci/_release_train_integrated_conflict_guard.py` (`NEEDS_OWNER_TRIAGE_LABEL`)
   - **Guardrail**:
     - `release-ejected`: **strictly prohibited to manually strip this label to force retry**; resolve the root cause via a compliant `Aimba-Combine-With-Commit` reconciliation patch or a standalone replacement PR.
     - `needs-owner-triage`: temporary isolation label used to unblock healthy downstream batches when a broken/deadlocked atomic unit stalls the queue; remove it promptly once the root cause is fixed or reconciliation is ready—never leave it permanently.
     - `<!-- aimba-owner-reject-isolation: ... -->`: hard non-convergeable isolation marker written on Owner final-review rejection; **cannot** be recovered via `Aimba-Combine-With-Commit` and must be resolved with a separate replacement PR.

9. **Dual-validator `worker_session` naming pitfall in `AIMBA_REVIEW_EVIDENCE`**
   - **Source modules**: `scripts/ci/release_train_receipt_ledger.py` (`verify_review_sessions_with_providers`), `scripts/ci/release_train_common.py` (`NON_CHATGPT_WORKER_RE`, `CANONICAL_NON_CHATGPT_WORKER_RE`), `scripts/ci/publish_review_evidence.py`, AMBA repo `scripts/ci/check_release_boarding_preflight.py` (`NAMED_WORKER_SESSION_RE`)
   - **Cause & guardrail**: When `worker_session` is a pure UUID, `verify_review_sessions_with_providers` sets `worker_is_uuid=True` and queries ChatGPT `so-mcp`'s `chatgpt_jobs` table, causing non-ChatGPT workers (Gemini / OpenCode / Antigravity subagents) to fail with `has no succeeded execution record in so-mcp`; meanwhile AMBA's `check_release_boarding_preflight.py` rejects `gemini:` (colon) and unrecognized prefixes (such as `flash-worker-*` or `independent-coldstart-*`). The server retains backward compatibility for historical merged `gemini:*` evidence, while `publish_review_evidence.py prompt-check`/`submit` enforces the safe intersection `CANONICAL_NON_CHATGPT_WORKER_RE` (`^(?:gemini|opencode)-[a-z0-9][a-z0-9._-]{2,63}$`), e.g. `gemini-<suffix>` or `opencode-<suffix>` (disallowing placeholder suffixes).

10. **Unmerged open PRs targeting `release/*` are decoupled from the batch admission floor (Issue #482)**
    - **Source modules**: `scripts/ci/_release_train_batch_floor.py` (`_check_bypass`, `evaluate_batch_floor`, `evaluate_run_batch_floor`)
    - **Cause & guardrail**: Previously, any unready open PR on today's `release/YYYY-MM-DD` (`open_pr_count_on_today_branch != 0`) suppressed `exhausted_with_blockers` and `tail_drain`, stalling already-merged healthy commits in `batch_underfilled_waiting`. Starting with Issue #482, unmerged open PRs never block batch-floor release or retry countdowns (they simply ride the next train), and the AMBA batch threshold is raised to `50` distinct Issues (automatic physical commit hard cap `200`).

---

## 8. Operational Red-Lines (Strictly Prohibited)

1. **Never bypass branch protection**: Never force-push `refs/heads/main`, never permanently disable `lock_branch` outside authorized workflows, and never skip CI or Owner gates.
2. **Never hand-edit production systemd units**: Always update `oahcom/vm43-ops` and apply via `apply.sh`.
3. **Never run global `gh auth switch` on `vm-43-ubuntu`**: Multiple services share the default `gh` auth context; when elevated permissions are needed, inject `GH_TOKEN` only within a single command subshell.
4. **Never sideline backlogged legacy commits or evade joint promotion ownership without force majeure**: While unpromoted historical commits remain on the release branch, never skip legacy commits to push only your own PR or easier unrelated work; any developer or agent seeking to promote their own PR MUST automatically expand their task to "promote legacy commits + promote their own commit" (unless justified and recorded under explicit force majeure above).

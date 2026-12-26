# Multi-Repo Unified Release Train & AMBA Governance Rollout Architecture

> **中文对应文档 / Chinese counterpart:** [MULTI_REPO_RELEASE_TRAIN_ARCHITECTURE.zh-CN.md](MULTI_REPO_RELEASE_TRAIN_ARCHITECTURE.zh-CN.md)
>
> - **Master Requirement Issue:** `oahcom/aimba-release-train#496`
> - **Linked Host Runtime Issue:** `oahcom/vm43-ops#205`
> - **Design Status:** [Architecture v1.4 (Adversarially reviewed by local PC Gemini + three independent cold-start subagent audits; closes cross-UID `provenance-verifier` `StateDirectory`, `daily_batch_ff` auto-merge primary governance guard, and all 4 parameterless `load_required_checks()` sites) / Not merged to `main`, zero production runtime changes]
> - **Baseline Anchors (2026-12-26):**
>   - `oahcom/aimba-release-train` `origin/main`: `75e3500036ff3e85c70f028bfdbc127a7baa7ec3` (includes `#497`, `#499`)
>   - `oahcom/vm43-ops` `origin/main`: `de249497a930b47aac5f774ea1fb92e9a7d8afc9`

---

## 1. Background, [Production Baseline], and L0 Non-Negotiable Invariants

### 1.1 [Production Baseline] Inventory
Although `#320` and `oahcom/vm43-ops#160` established `oahcom/aimba-release-train` as the single unified release train with `scripts/ci/repo_profile.py` and 3 checked-in profiles, the complete AMBA governance pipeline (Owner Gate, Stage 1 -> Stage 2 blind review, OIDC trigger, provenance verification, baseline digest, and isolated runtime state) remains single-tenant to AMBA:

1. **Active Profiles Today:**
   - `oahcom/AiMemoryBrainArchitecture` (`enabled: true`): `daily_batch_ff` + 11 Owners (A–K) + `aimba_digest` + Turbo daemon.
   - `oahcom/chatgpt-session-ops` (`enabled: true`): `single_pr_squash` + 2x2 `gemini_receipts` only + `so-mcp` deploy circuit breaker (no Owner Gate, no OIDC trigger).
   - `oahcom/aimba-release-train` (`enabled: false`): `single_pr_squash` + no review evidence gate.
2. **Seven Source-Verified Single-Tenant Blockers:**
   - **Hardcoded Owner Letters & Roster:** `owner_scope_roster.py:84-87` (v2 mandates `"J"`/`"K"`, L333 hardcodes `B–K`), `_owner_approval_hmac.py:47,370` (`^[A-K]$`), `release_train_receipt_ledger.py:67-68,222` (`[A-K]`), `owner_verdict.py:387,738-764,1445` (`owner[ \t]+[a-k]` conflict regex + AMBA default fallback), `_owner_approval_stage.py:143,183,211,230` (hardcodes `Owner B–K` and AMBA-specific legacy noise exemptions `AID-2027-018` / `Work Item manifest schema`).
   - **Merge Mode / Review Gate Coupling:** `repo_profile.py:215-253` forces `single_pr_squash` to use `gemini_receipts` only and forbids `owner_gate_and_review_evidence` and `require_linked_issue`.
   - **Single-Tenant State & Baseline Paths:** `owner_gate_state.py:667` (`pr_owner_gate_attempts.json`), `_release_train_integrated_conflict_guard.py:21` (`integrated_conflict_replay_state.json`), and `release_train_turbo.py:164` / `chatgpt_eval_dispatch.py:64,184` / `release_train_preflight.py:24` bind to a single `/var/lib/aimba/baseline_digest.md` (with AMBA-only JSON keys), `mirror.git`, and `status.json`.
   - **Single-Repo OIDC Trigger Gateway:** `owner_gate_http_trigger.py:75,94,111,195,346` accepts only a single `allowed_repository` string and runs embedded inside the AMBA Turbo process on `127.0.0.1:8794`.
   - **Cross-Repo `required_ci` Fallback Bug (4 Parameterless Call Sites Verified Repo-Wide):** `release_train_locking.py:210` (Phase 2 checkpoint recovery), `release_train_locking.py:415` (`ensure_branch_locks` watchdog), `release_train_stages.py:74` (`BranchUnlockGuard` fallback), and `release_train_stages.py:145` (`run_release_train` stages `ug.active_required`) all call parameterless `load_required_checks()` (legacy rationale: originally only AMBA used `repo_origin_main_file`, so no `repo` parameter was wired), silently falling back to the control plane's AMBA `main-required-contexts.json` or hardcoded `REQUIRED_CHECKS` and overwriting target-repo branch protection.
   - **Missing Explicit `repo` Binding in HMAC v1:** `_owner_approval_hmac.py:51-55,338-351` omits `repo` from both the `owner_approval_attestations` table and the HMAC payload, creating a cross-repo replay risk on shared-commit/forked repositories.
   - **Host Runtime Single-Tenant Bottlenecks (`oahcom/vm43-ops`):** `opt/provenance-verifier/config.py:14,41-42` (65 lines total; `allowed_repository` and `PROVENANCE_ALLOWED_REPOSITORY`) allows one repository, `bin/aimba-pr-preflight-stamp:65,68,75,103,604` (single-tenant attempt/baseline constants and `ALLOWED_REPOS` allowlist) allows AMBA only, and `systemd/aimba-lock-watchdog.service:29` (`ExecStart`) hardcodes 3 repositories.

### 1.2 L0 Non-Negotiable Invariants (Inheriting `#320`, `#353`, `vm43-ops#160`)
1. **Unidirectional Acyclic Trust Chain DAG:** `[root/sudo manual approval] -> oahcom/vm43-ops -> oahcom/aimba-release-train -> all active product repositories`.
2. **Zero Auto-Merge & Zero Lock Mutation for `oahcom/vm43-ops`:** `FORBIDDEN_AUTO_MERGE_REPOS = frozenset({"oahcom/vm43-ops"})` stays hardcoded and non-configurable; `vm43-ops` permits read-only PR Owner Gate pre-review comments only.
3. **No Auto-Rollback in `aimba-release-train-turbo`:** Rollbacks happen via GitHub `main` revert + `svc-deploy` re-materializing immutable snapshots.
4. **Narrow Contract Between `vm43-ops` and `aimba-release-train`:** Host deploy gates enforce generic systemd process invariants + versioned `[aimba-health-v1]` telemetry only, never internal train log internals.
5. **Transport-Only Boundary for `chatgpt-session-ops` (`so-mcp`):** Zero business control-plane SQLite tables and zero local circuit breakers.
6. **Do Not Roll Out AMBA Pure-Architecture Domain Gates to Code Repos:** Exclude `GOV-DOC-001/002` document metadata, `AID-2026-*` Work Item manifests/blob pins, `BMCP conformance`, `pure-arch-guard`, and the 24 memory-brain architecture invariants.
7. **Anti-Over-Engineering & Hygiene:** New production files strictly `< 1,000` lines; zero raw `os.open/os.close` on SQLite DB/`-wal`/`-shm`/`-journal` files; all runtime parameters must be bounded environment variables (fail-closed); daemon completion requires busy-state restart cgroup drain + real business cycle log output.

---

## 2. Seven Autonomous Architectural Decisions (Result, Rationale, and All Options)

| # | Decision Topic | All Options Considered | Decision | Rationale |
| :-: | :--- | :--- | :--- | :--- |
| D1 | Active repository scope | A. All 29 repos indiscriminately<br>B. Only 9 repos in `repo-baselines.json`<br>C. 10 core active repos + 2 watch repos, exclude 18 | **Option C** | The 18 excluded repos are dormant, empty, disposable labs, or unmodified forks; private active repo `opencode-supervisor` is added |
| D2 | Governance rollout scope | A. Copy all 40 AMBA workflows + 220 scripts<br>B. Minimal CSO mode without Owner Gate<br>C. Roll out the 6 core release-train governance engines, strip pure-arch-only gates | **Option C** | Preserves V2 dual-review, custom Owner Gate, OIDC, watchdog, and preflight without breaking code repos on `GOV-DOC` or mandatory bilingual gates |
| D3 | Merge mode vs. review gate decoupling | A. Force `daily_batch_ff` everywhere<br>B. Force `single_pr_squash` everywhere<br>C. Decouple merge strategy from review gate so both support full Owner Gate | **Option C** | High-throughput repos (AMBA, `AiMemoryBrain`) use `daily_batch_ff`; 7 service/code repos use `single_pr_squash + Owner Gate` without daily branch back-sync overhead; `vm43-ops` stays pre-review-only |
| D4 | Source of truth for per-repo Owner configs | A. Centralize everything in `aimba-release-train`<br>B. Keep everything in target repos with no sharing<br>C. Global contract/12Q/Schema v3 in control plane; custom roster & prompts in target `origin/<default_branch>` | **Option C** | Directory layouts evolve with target repos; reading strictly from trusted `origin/<default_branch>` prevents PR self-tampering |
| D5 | Repo-side CI gate distribution | A. Copy-paste 10 copies of scripts & YAML<br>B. Git submodules<br>C. Pin 40-char SHA GitHub Reusable Workflows from public `aimba-release-train` + thin caller YAML | **Option C** | Eliminates 10x drift and avoids 10-PR security patch fan-outs |
| D6 | Host (`vm43`) runtime topology | A. Per-repo daemon + per-repo port + nginx edits<br>B. Single serial loop for all 10 repos<br>C. Standalone multi-repo OIDC trigger (`8794`) + multi-repo `provenance-verifier` (`8793`) + `turbo@` for 2 batch repos + 1 unified `single-pr` reconciler timer + unified baseline sync | **Option C** | Avoids 23+ systemd unit sprawl (`#353`): only 2 batch repos keep daemons, 7 single-PR repos use event-driven OIDC + 1 reconciler timer; per-repo locks/state/breakers remain isolated with zero nginx/port edits |
| D7 | Tiered per-repo Owner sizing | A. 11 Owners (A–K) for every repo<br>B. 2 Owners for all non-AMBA repos<br>C. 3 tiers (L3: 8–11 / L2: 4–5 / L1: 3), always retaining Chief + Domain + Quality/Simplicity | **Option C** | Aligns review depth with repo complexity and LLM 5h/weekly quota budgets |

---

## 3. System Topology & Trust Boundaries

```mermaid
flowchart TD
    Root["root / sudo manual approval"] -->|"manual merge + ./apply.sh"| VM43["oahcom/vm43-ops (Host Trust Root, Auto-Merge Forbidden)"]
    VM43 -->|"narrow contract svc-deploy / systemd / nginx"| Nginx["nginx :443 (so-mcp.oachom0831.xyz)"]

    Nginx -->|"/v1/provenance/verify"| PV["provenance-verifier.service (127.0.0.1:8793)\nMulti-repo dual-claim OIDC verification"]
    Nginx -->|"/v1/owner-gate/trigger"| OGT["aimba-owner-gate-trigger.service (127.0.0.1:8794)\nStandalone multi-repo OIDC gateway + bounded workers"]

    VM43 -->|"run_from_main.sh immutable snapshots"| ART["oahcom/aimba-release-train (Unified Control Plane)"]
    ART -->|"Template: turbo@<slug>"| Batch["daily_batch_ff repos\n(AMBA, AiMemoryBrain)"]
    ART -->|"Unified single-PR reconciler timer\n+ Event-driven OIDC"| Single["single_pr_squash + Owner Gate repos\n(ART, CSO, AMA, ASIP, 9router, MDK, OS)"]
    ART -->|"--ensure-locks-all"| WD["aimba-lock-watchdog.service\nIterates list_watchdog_profiles()"]
    OGT -->|"Dedicated read-only token (zero write)\npre_review_only=true"| VM43

    ART <-->|"SQLite lease eval slots\n/var/lib/aimba-release-train/eval_slots.sqlite3"| Eval["Gemini Bridge (3394/3393) + so-mcp ChatGPT fallback"]
    PV -->|"Read-only SQLite authorizer"| DB["/var/lib/so-mcp/work-items.sqlite3\n+ receipts.sqlite3"]
    ART -->|"HMAC v2 (with repo column)"| AttDB["/var/lib/aimba-release-train/owner-attestations/\nowner_approval_attestations.sqlite3"]
    Sync["repo-baselines-sync.timer"] -->|"Atomic per-repo digest"| BL["/var/lib/so-mcp/repo-baselines/<slug>/baseline_digest.json"]
    Single -->|"Optional post_merge_deploy"| Deploy["sudo /usr/local/sbin/svc-deploy <service>\nBusy-restart cgroup drain + cycle output assertion"]
```

### Trust & Isolation Boundaries
1. **Hard Credential Isolation:** `so-mcp` holds read-only PATs only (`/etc/so-mcp/repo-baselines-sync.env`); Owner HMAC keys (`/etc/aimba/owner-approval-hmac.key`) and Ed25519 private keys (`/etc/aimba-owner-gate/signing.key`) remain `0400/0600 root:root`, reachable by non-root callers only through `aimba-pr-preflight-stamp`; **the main release-train GitHub token/App MUST have zero `contents:write`/`administration:write` permissions on `oahcom/vm43-ops`**, using a dedicated read-only + PR-comment token for `vm43-ops` pre-review.
2. **State Isolation & Lease Reclamation:** Each repo owns dedicated `lock_file`, `<lock_file>.tx.json`, `status-<slug>.json`, `attempts-<slug>.json`, `integrated-conflict-<slug>.json`, `circuit_breaker_path` (existing `oahcom/chatgpt-session-ops` retains its legacy URL-encoded `/var/lib/aimba-release-train/circuit-open-oahcom_2fchatgpt-session-ops.json` path so upgrades never ignore an open breaker; newly onboarded repos with `deploy_service` use `circuit-open-<slug>.json`, all explicitly declared in Profile), and `mirror-<slug>.git`, enforced for global uniqueness in `load_all_repo_profiles()`; all attempt reservations and global eval slots carry `lease_expires_at` timestamps so `SIGKILL` crashes never leave permanent deadlocks; **OIDC `jti` anti-replay SQLite stores are physically split by service UID & systemd sandbox** — `aimba-owner-gate-trigger.service` (`root`, `UMask=0077`) writes `/var/lib/aimba-release-train/oidc_jti_replay.sqlite3`, while `provenance-verifier.service` (`User=so-mcp`, `ProtectSystem=strict`) uses `StateDirectory=provenance-verifier` to write exclusively to `/var/lib/provenance-verifier/oidc_jti_replay.sqlite3` (never cross-UID shared).
3. **Anti-Self-Weakening & Tamper-Proof Loading:** Per-repo `release-owners.json`, Owner prompts, and required CI files are always loaded from `origin/<default_branch>` via `git show`; Reusable Workflows are pinned to 40-char commit SHAs and **never trust caller `inputs` for `repo`/`pr`/`sha`** (all derived from `github.*`; terminology contrast: `claims["sha"]` is the temporary merge commit SHA created by GitHub Actions on `pull_request` i.e. `github.sha`, whereas `head.sha` is the PR source branch tip commit SHA i.e. `github.event.pull_request.head.sha` — never conflate them); an unbypassable shared **`_governance_path_guard.py` (`protected_governance_paths`) gate** is enforced at **all automated merge/integration entrypoints** — (1) `scripts/ci/_release_train_auto_merge.py` (`daily_batch_ff` PR -> `release/YYYY-MM-DD` auto-squash-merge), (2) `scripts/ci/release_train_selection.py` (selecting unmerged open PRs for automated batch integration), and (3) `scripts/ci/release_train_single_pr.py` (`single_pr_squash` PR -> `main` auto-squash-merge) — blocking auto-merge on any PR modifying `release-owners.json`, `.ai/owners/**`, `main-required-contexts.json`, `.github/workflows/**`, or core control-plane train modules (requiring manual admin Approve + `CODEOWNERS`), while allowing legitimate governance PRs manually approved and merged into `release/YYYY-MM-DD` by an admin to promote cleanly to `main` without deadlocking `release/* -> main`.

---

## 4. Core Configuration Schemas (Fail-Closed)

### 4.1 `RepoProfile` Schema v2 (`scripts/ci/config/repo-profiles/<owner>__<repo>.json`)
- Supports both `schema_version: 1` (migration period) and `schema_version: 2` (multi-repo standard); rejects unknown keys, symlinks, and relative paths.
- **Key Additions & Decoupling:**
  1. Decouples `single_pr_squash` from `gemini_receipts`, permitting `provider: "owner_gate_and_review_evidence"` and `require_linked_issue: true | false`. Enforces a **Fail-Closed mutual-exclusion invariant**: when `review_gate.provider == "owner_gate_and_review_evidence"`, `clean_review_rounds == 0`, `reviews_per_round == 0`, and `gemini_hmac_key_path is null` are mandatory (matching production `oahcom__AiMemoryBrainArchitecture.json:18-20`), otherwise `RepoProfileError` is raised.
  2. Adds `pre_review_only: bool` (default `false`): valid only with `enabled: false` and `governance_flags.auto_squash_merge: false` (used by `oahcom/vm43-ops`).
  3. Extends `review_gate` flatly (preserving backward compatibility with existing `repo_profile.py:58` `review_gate.baseline_mode`) with `owners_config_source` (`"target_origin_main"` | `"control_plane"`), `non_blocking_baseline_noise: list[str]`, `baseline_digest_path`, and `baseline_max_age_seconds` (`[60, 86400]`); adds `oidc_trigger`, `governance_flags` (`bilingual_sync_required`, `require_eleven_questions`, `auto_squash_merge`), and per-repo `integrated_conflict_state_file` + `git_mirror_path` under `state_isolation`; retains legacy `_2f` `circuit_breaker_path` for `oahcom/chatgpt-session-ops` while new repos use `circuit-open-<slug>.json`.

### 4.2 `release-owners.json` Schema v3 (`origin/<default_branch>:scripts/ci/config/release-owners.json`)
- Backward-compatible with v1/v2; all new repos use `schema_version: 3`.
- **Fail-Closed Validation Rules:**
  - `repo` (required): must match the target repository slug verbatim.
  - `chief_owner` (required): must exist in `owners` with `is_chief_owner === true` (exactly one chief owner).
  - `owners`: cardinality in `[2, 16]` (at least 1 chief + 1 Stage 1 owner); **no hardcoded requirement for `"J"` or `"K"`**.
  - **Strict Owner ID Lexicon:** `^[A-Z][A-Z0-9_]{0,15}$`, rejecting reserved tokens `{"ALL", "NONE", "AUTO", "UNKNOWN", "BATCH_BLOCK"}`.
  - `global_contract_source`: `"control_plane"` (default) or `"target_repo"`; every owner `prompt_path` must be a safe relative path existing in `origin/<default_branch>`.

---

## 5. Control Plane Refactoring Map (`oahcom/aimba-release-train`)

Strictly preserves `< 1,000` lines per new production file and `#353` anti-over-engineering rules:

| Module / New Submodule | Refactoring Scope & Invariants |
| :--- | :--- |
| `repo_profile.py` + `_repo_profile_v2.py` | Split v2 validation and cross-profile collision checks into `_repo_profile_v2.py` (noting in-flight PR `#493` expands `repo_profile.py` to ~909 lines and adds `main_sync_compliance`, so Phase 1A keeps `repo_profile.py` edits minimal to stay strictly `< 1,000` lines and preserves `main_sync_compliance` compatibility); decouple `single_pr_squash` from `gemini_receipts`; retain non-configurable `FORBIDDEN_AUTO_MERGE_REPOS` + `pre_review_only`. |
| `owner_scope_roster.py` | Support Schema v3 (drop hardcoded `J`/`K` requirement, enforce Owner ID regex + `repo` match); render dynamic Stage 1 roster headers instead of hardcoded `B–K`. |
| `_owner_approval_hmac.py` | **Upgrade to HMAC v2 + table rebuild migration:** rebuild `owner_approval_attestations.sqlite3` (never bare `ALTER TABLE ADD COLUMN`) to include `repo` in the composite unique index and add `hmac_version` (backfilling legacy AMBA rows with `hmac_version=1` read-only before cutoff); all new writes mandate `hmac_version=2` + non-empty `norm_repo` in HMAC payload + `WAL`/`busy_timeout=15000`/`BEGIN IMMEDIATE`; widen `_OWNER_ID_RE` to `^[A-Z][A-Z0-9_]{0,15}$`. |
| `owner_verdict.py`, `_owner_approval_stage.py`, `release_train_receipt_ledger.py` | Generalize Owner ID matching while preserving Unicode homoglyph anti-bypass logic; inject `non_blocking_baseline_noise` from `RepoProfile` (removing hardcoded `AID-2027-018` from `_owner_approval_stage.py`); require non-empty `repo` binding in SQLite verification and receipt reuse; add `lease_expires_at` to all attempt reservations. |
| `release_train_single_pr.py` + `_release_train_auto_merge.py` + `_single_pr_owner_gate.py` + shared `_governance_path_guard.py` | **Primary auto-merge boundary across both modes:** wire shared `_governance_path_guard.py` (`protected_governance_paths` auto-merge block) into both `_release_train_auto_merge.py:apply_auto_squash_merge_for_action` (`pr_owner_gate.py:537`, `daily_batch_ff` PR -> `release/YYYY-MM-DD`) and `release_train_single_pr.py` (`single_pr_squash` PR -> `main`); in `single_pr_squash`, chain `_governance_path_guard.py` + `AIMBA_REVIEW_EVIDENCE` V2 + Stage 1->2 Owner Gate + Ed25519 receipt verification before atomic unlock/squash/relock + optional `svc-deploy` circuit breaker. |
| `release_train_locking.py` & `release_train_selection.py` & `release_train_stages.py` | **Fix all 4 parameterless `load_required_checks()` cross-repo fallback sites:** pass explicit target `repo_root` / `profile.required_ci` at `release_train_locking.py:210,415` and `release_train_stages.py:74,145` (Fail-Closed when `repo_origin_main_file` is missing, never falling back to control-plane AMBA config); wire `_governance_path_guard.py` into `release_train_selection.py` when selecting unmerged open PRs for automated batch integration, while explicitly allowing admin-manually-approved governance commits already merged on `release/YYYY-MM-DD` to promote to `main` (preventing promotion deadlock); add `--ensure-locks-all` and `--run-all-single-pr`. |
| `chatgpt_eval_dispatch.py`, `release_train_turbo.py`, `release_train_preflight.py` + `_eval_concurrency_pool.py` | Support per-repo `baseline_digest.json` under `repo_baseline` mode; use **SQLite lease slot table `/var/lib/aimba-release-train/eval_slots.sqlite3`** (`WAL` + `BEGIN IMMEDIATE` + `lease_expires_at` + FIFO fairness, eliminating `flock` FD inheritance leaks and rolling-restart `N` drift); enforce `O_CLOEXEC` + `close_fds=True` on all remaining `flock` descriptors. |
| `owner_gate_http_trigger.py` | Multi-repo routing table from `repo-profiles/*.json`; **strict GitHub Actions OIDC verification** (remove direct in-repo `pull_request` workflow fallback; require pinned 40-char SHA Reusable Workflow in `job_workflow_ref`; because `job_workflow_ref` no longer contains `@refs/pull/<pr>/merge`, extract `token_pr` from `claims["workflow_ref"]` (`^<repo>/<caller_workflow_path>@refs/pull/([1-9][0-9]*)/merge$`) and cross-check `claims["ref"] == f"refs/pull/{token_pr}/merge"` + `payload.pr_number == token_pr`; distinct `aud` per endpoint; bind `claims["sha"] == payload.github_sha` for the `pull_request` temporary merge commit `github.sha` while verifying authoritative PR `head.sha` via GitHub API `_default_fetch_single_pr` against `payload.head_sha`; persist `jti` anti-replay table in SQLite `/var/lib/aimba-release-train/oidc_jti_replay.sqlite3` (`WAL + busy_timeout=15000 + BEGIN IMMEDIATE`, TTL pruned by `exp`) so `svc-deploy` restarts never reopen replay windows; `repository == payload.repo`; shared read-only OIDC module with `provenance-verifier`); `ShutdownSignalGuard` `503` drain + lease expiry + systemd `KillMode=control-group` kernel-atomic cleanup. |
| Reusable CI Suite (`scripts/ci/reusable/` + `.github/workflows/reusable-*.yml`) | Extract 6 de-hardcoded repo-side gate scripts from AMBA and publish 3 SHA-pinned Reusable Workflows (`reusable-pr-release-gate.yml`, `reusable-owner-gate-oidc.yml`, `reusable-baseline-digest.yml`) that derive `repo`/`pr`/`sha` strictly from `github.*` context (never caller `inputs`), with `reusable-owner-gate-oidc.yml` sending both `github_sha` (`github.sha`) and `head_sha` (`github.event.pull_request.head.sha`). |

---

## 6. Host Runtime & Baseline Sync Design (`oahcom/vm43-ops` + `oahcom/chatgpt-session-ops`)

1. **Multi-Repo `opt/provenance-verifier/`** (aligned with `vm43-ops#124`): Add `PROVENANCE_ALLOWED_REPOSITORIES_FILE` JSON allowlist with backward compatibility; enforce distinct `aud`, dual-claim `workflow_ref` + pinned 40-char SHA `job_workflow_ref`, `claims["repository"] == payload.repo`, and `claims["sha"] == payload.github_sha` (separated from PR `head.sha`); add `StateDirectory=provenance-verifier` to `systemd/provenance-verifier.service` (`User=so-mcp`, `Group=so-mcp`, `ProtectSystem=strict`) so its SQLite `jti` anti-replay store writes exclusively to `/var/lib/provenance-verifier/oidc_jti_replay.sqlite3` (`WAL + busy_timeout=15000 + BEGIN IMMEDIATE`), never touching `root`-owned `/var/lib/aimba-release-train/` and never polluting `/var/lib/so-mcp/` (preserving L0 Invariant 5).
2. **Trimmed Systemd Units & Network Entry (5 core unit groups instead of 23+, honoring `#353`):**
   - Standalone `systemd/aimba-owner-gate-trigger.service` (`127.0.0.1:8794`, `User=root`, `UMask=0077`, `ProtectSystem=strict`, `KillMode=control-group`, `TimeoutStopSec=60`, `ReadWritePaths=/var/lib/aimba-release-train /var/lib/so-mcp`, matching `aimba-release-train-turbo.service:14,19,27`, writing its own `/var/lib/aimba-release-train/oidc_jti_replay.sqlite3`); zero nginx location changes on `so-mcp-domain.conf`.
   - Template unit `systemd/aimba-release-train-turbo@.service` **only for the 2 `daily_batch_ff` repos** (AMBA, `AiMemoryBrain`).
   - **1 unified reconciler timer** `systemd/aimba-release-train-single-pr.service` + `.timer` (`run_from_main.sh --run-all-single-pr`) backing all 7 `single_pr_squash` repos alongside event-driven OIDC triggers, eliminating 14 redundant per-repo units.
   - `systemd/aimba-lock-watchdog.service` executes `run_from_main.sh --ensure-locks-all`.
   - Update `ops-manifest.json`, `bin/svc-deploy`, and `lib/aimba_turbo_deploy_gate.py`; `svc-deploy` busy-restart cycle probes check **only the target unit being deployed** using health/cycle heartbeats without competing for LLM eval slots.
3. **Multi-Repo `bin/aimba-pr-preflight-stamp`:** Expand `ALLOWED_REPOS` map with per-repo `sync-repo`, `attempts-<slug>.json`, and `baseline_digest.json` isolation while keeping `root`-only HMAC key boundaries and no-symlink checks.
4. **Unified Baseline Digest Sync (`chatgpt-session-ops:scripts/sync_repo_baselines.py` + `vm43-ops:etc/so-mcp/repo-baselines.json`):** Add `oahcom/opencode-supervisor` and atomically emit `/var/lib/so-mcp/repo-baselines/<slug>/baseline_digest.json` (with exact 40-char `head_sha`, `repo`, `baseline_sha256`, `synced_at_utc`, `baseline_prompt`) while maintaining zero business control-plane tables in `so-mcp`.

### 6.1 Bounded Runtime Environment Variables (Fail-Closed)

| Env Variable | Component | Default | Valid Bounds | Purpose |
| :--- | :--- | :---: | :---: | :--- |
| `AIMBA_GLOBAL_EVAL_MAX_CONCURRENCY` | Control plane | `3` | int `[1, 8]` | Global cross-repo SQLite lease LLM evaluation slot cap (`/var/lib/aimba-release-train/eval_slots.sqlite3`) |
| `AIMBA_EVAL_SLOT_WAIT_TIMEOUT_SECONDS` | Control plane | `180` | int `[10, 1800]` | Max wait to acquire an eval slot |
| `AIMBA_OWNER_GATE_STOP_GRACE_SECONDS` | `owner-gate-trigger` | `30` | int `[5, 120]` | Bounded `SIGTERM` worker drain grace |
| `AIMBA_OWNER_GATE_HTTP_MAX_WORKERS` | `owner-gate-trigger` | `4` | int `[1, 16]` | HTTP trigger worker thread count |
| `AIMBA_OWNER_GATE_HTTP_MAX_QUEUE` | `owner-gate-trigger` | `64` | int `[4, 256]` | In-memory queue cap (`429` when full) |
| `AIMBA_OWNER_GATE_MAX_PRS_PER_CYCLE` | Train / single-PR | `2` (high: `10`) | int `[1, 50]` | Per-cycle candidate PR cap |
| `AIMBA_BASELINE_MAX_AGE_SECONDS` | `eval_dispatch` / `turbo` | `3600` | int `[60, 86400]` | Max baseline digest age |
| `AIMBA_CHILD_TERMINATE_GRACE_SECONDS` | `signal_guard` | `3` | float `[0.5, 30.0]` | Same-UID child process-group (`PGID`) `SIGTERM` -> `SIGKILL` escalation grace (cross-UID / `setsid()` production trees are reaped by systemd `KillMode=control-group`) |
| `SVC_DEPLOY_CGROUP_DRAIN_TIMEOUT_SECONDS` | `vm43-ops:svc-deploy` | `60` | int `[10, 300]` | Max wait for old cgroup PIDs to drain on restart |
| `SVC_DEPLOY_CYCLE_PROBE_TIMEOUT_SECONDS` | `vm43-ops:svc-deploy` | `180` | int `[15, 600]` | Max wait for real `[aimba-health-v1]` cycle log |

---

## 7. Adversarial Self-Critique (5 Failure Axes + Residual Blind Spots)

1. **Busy-State Restarts:** `ShutdownSignalGuard` stops accepting new HTTP triggers (`503`) with bounded drain; all attempt reservations and eval slots carry `lease_expires_at` so `SIGKILL` crashes self-heal on restart/expiry; Phase 2 `<lock>.tx.json` is isolated per repo; `svc-deploy` enforces cgroup-drain + target-unit cycle-output assertions without competing for LLM slots.
2. **Concurrency & Cross-Repo Replay:** Table-rebuild migration adds `repo` to the composite unique index + `hmac_version` + HMAC v2 domain separation (v1 restricted to legacy AMBA cutoff); SQLite lease eval slots (`/var/lib/aimba-release-train/eval_slots.sqlite3`, `WAL`/`BEGIN IMMEDIATE`/FIFO) replace raw `flock` slot files, with `O_CLOEXEC` + `close_fds=True` on all remaining `flock` FDs; `run_from_main.sh` immutable SHA snapshots eliminate cache clobbering.
3. **Signals & Grandchild Process Trees:** Never rely on non-root `-pgid` kills across UIDs; systemd `KillMode=control-group` + bounded `TimeoutStopSec` (and optional transient scope `cgroup.kill`) provides kernel-atomic process-tree zeroing alongside `close_fds=True`.
4. **Bypass & Spoofing Vectors:** Remove direct in-repo `pull_request` OIDC fallback; require pinned 40-char SHA Reusable Workflow in `job_workflow_ref` (deriving `repo`/`pr`/`sha` strictly from `github.*`), extract `token_pr` from `claims["workflow_ref"]` + `claims["ref"]`, enforce distinct `aud` per endpoint, verify `claims["sha"] == payload.github_sha` (merge SHA) separately from authoritative GitHub API PR `head.sha`, persist `jti` anti-replay in per-UID SQLite stores (`root` 8794 -> `/var/lib/aimba-release-train/oidc_jti_replay.sqlite3`; `so-mcp` 8793 via `StateDirectory=provenance-verifier` -> `/var/lib/provenance-verifier/oidc_jti_replay.sqlite3`) across restarts without cross-UID permission faults, and enforce `repository == payload.repo`; enforce shared `_governance_path_guard.py` (`protected_governance_paths`) at all automated merge/integration boundaries (`_release_train_auto_merge.py` + `release_train_selection.py` open-PR selection + `release_train_single_pr.py`) covering `release-owners.json`/`.ai/owners/**`/`main-required-contexts.json`/`.github/workflows/**` while allowing admin-manually-approved governance commits on `release/*` to promote to `main`; enforce physical credential-level zero-write isolation for `oahcom/vm43-ops`; restrict Owner IDs to `^[A-Z][A-Z0-9_]{0,15}$`.
5. **Control-Plane Bootstrap Deadlock:** Core `scripts/ci/release_train*.py` / `repo_profile.py` edits hit `protected_governance_paths` (no unattended self-merge); mandatory `ci-contract-check` + full pytest before merge; 6 immutable historical snapshots retained by `run_from_main.sh` with documented manual revert SOP.

### 7.1 Explicit Residual Blind Spots
1. **Admin Token Visibility:** Current `oahcom0831-design` token lacks `admin` scope on `oahcom/*` (cannot inspect live branch protection or access private `oahcom/rmc-sandbox-connector`); rollout requires an `oahcom` admin-scoped token.
2. **10-Repo Concurrency Quota Curve:** Real 5h/weekly quota burn and `vm43` memory peaks under 10 active repos must be calibrated via phased canary rollout (4 pilot repos: 2 `daily_batch_ff` + 2 `single_pr_squash` -> batches of 2–3).
3. **In-Flight PR & Branch Drift:** `chatgpt-session-ops` (15 open PRs), `auto-swicth-ip`, and `9router` have pre-existing open PR backlogs or branch drift requiring per-repo reconciliation before enabling auto-merge.
4. **Live Reusable Workflow OIDC JWT Capture:** Exact `workflow_ref` / `job_workflow_ref` claim values under GitHub Actions `pull_request` + external Reusable Workflow must be verified with a real live workflow run during Phase 2 pilot onboarding.

---

## 8. Mandatory Automated Gate Contracts (CI Tests + Post-Deploy Assertions)

### 8.1 Mandatory CI Unit/Integration Tests (No Pure Mocks)
- Same-UID real subprocess/grandchild `SIGTERM` reaping (`PGID` zeroing) and SQLite lease eval slot (`eval_slots.sqlite3`) reclamation tests for `owner_gate_http_trigger` and multi-repo workers (cross-UID / `setsid()` production daemon trees never rely on non-root `-pgid` and are verified via systemd `KillMode=control-group` + §8.2 `svc-deploy` cgroup PID zeroing assertions).
- Busy-state interrupt -> lock/attempt rollback -> restart idempotent resume tests.
- Concurrent multi-repo `run_from_main.sh` immutable snapshot stress test.
- Cross-repo security negative tests: HMAC v2 cross-repo replay rejection, OIDC claim spoofing rejection (`403` on repo/`workflow_ref`/`ref`/non-pinned `job_workflow_ref`/`claims["sha"] != payload.github_sha` and per-service SQLite `jti` replay across restart for both 8794 `/var/lib/aimba-release-train/oidc_jti_replay.sqlite3` and 8793 `/var/lib/provenance-verifier/oidc_jti_replay.sqlite3`), `load_required_checks` fail-closed across all 4 call sites (`release_train_locking.py:210,415` and `release_train_stages.py:74,145`) on missing target file, `vm43-ops` auto-merge/watchdog/auto-squash rejection, and `_governance_path_guard.py` auto-merge rejection across `_release_train_auto_merge.py` / `release_train_selection.py` / `release_train_single_pr.py` plus positive promotion test for admin-approved governance commits on `release/*`.
- Existing static guards: SQLite raw `os.open` AST guard, `< 1,000`-line file guard, and `ci-contract-check`.

### 8.2 Mandatory Post-Deploy Automated Assertions (`vm43-ops:bin/svc-deploy` & `lib/aimba_turbo_deploy_gate.py`)
For all daemon units (`aimba-owner-gate-trigger.service`, `aimba-release-train-turbo@*.service`), `svc-deploy` exits non-zero unless ALL 4 checks pass:
1. Capture pre-restart `MainPID` and cgroup PID set (`/sys/fs/cgroup/.../cgroup.procs`).
2. Restart and assert all historical PIDs (including grandchildren) drain to zero within `SVC_DEPLOY_CGROUP_DRAIN_TIMEOUT_SECONDS`.
3. Assert stable new `MainPID`, `ActiveState == active`, `SubState == running`, `NRestarts == 0`, and zero `PRIORITY <= 4` crashes (`code=dumped`/`SIGBUS`/`SIGSEGV`/OOM/`Traceback`).
4. Assert at least one real `[aimba-health-v1]` telemetry line under the new `InvocationID` matching `expected_scripts_sha` (`status in {"ready", "cycle_ok"}`; plus HTTP `200 {"status":"ok"}` on `127.0.0.1:8794/healthz` for the OIDC trigger daemon).

---

## 9. 10 Core Active Repos + 2 Watch Repos Adaptation Matrix

| # | Repository | Tier / Owners | Merge Mode | Prerequisite / Key Adaptation |
| :-: | :--- | :--- | :--- | :--- |
| 1 | `oahcom/AiMemoryBrainArchitecture` | L3 / 11 (A–K) | `daily_batch_ff` | Upgrade Profile to v2; move AMBA noise exemptions into Profile |
| 2 | `oahcom/aimba-release-train` | L2 / 4 (`A`, `B`, `I`, `K`) | `single_pr_squash` + Owner Gate | Add 4 prompts + Reusable Gate + bootstrap recovery runbook |
| 3 | `oahcom/chatgpt-session-ops` | L2 / 5 (`A`, `B`, `C`, `I`, `K`) | `single_pr_squash` + Owner Gate + `so-mcp` deploy | Upgrade from `gemini_receipts` to Owner Gate; drain 15 open PRs |
| 4 | `oahcom/AiMemoryBrain` | L3 / 11 (A–K Rust-adapted) | `daily_batch_ff` | Reuse 14-crate routing; adapt prompts for Rust + `spec-lock` |
| 5 | `oahcom/ai-memory-adapter` | L2 / 4 (`A`, `B`, `C`, `I`) | `single_pr_squash` + Owner Gate | Pin required checks + 4 prompts + branch protection |
| 6 | `oahcom/vm43-ops` (private) | L2 / 4 (`A`, `B`, `I`, `K`) | **Pre-review only (`pre_review_only: true`)** | Security-focused prompts + private OIDC trigger; zero auto-merge |
| 7 | `oahcom/auto-swicth-ip` | L2 / 4 (`A`, `B`, `C`, `K`) | `single_pr_squash` + Owner Gate | **Build baseline PR pytest/lint CI** + reconcile branch drift |
| 8 | `oahcom/9router` | L2 / 4 (`A`, `B`, `C`, `K`) | `single_pr_squash` + Owner Gate | **Build PR lint/test/build CI** + reconcile `main`/`master-oa` drift |
| 9 | `oahcom/mc-decision-knowledge` | L1 / 3 (`A`, `B`, `K`) | `single_pr_squash` + Owner Gate | **Build schema + pytest PR CI** + 3 prompts |
| 10 | `oahcom/opencode-supervisor` (private) | L1 / 3 (`A`, `B`, `K`) | `single_pr_squash` + Owner Gate | **Create `.ai/BASELINE_PROMPT.md` + pytest CI** + private token grant |
| Watch 1 | `oahcom/MCP-SuperAssistant-G` | L1 / 3 (optional) | `single_pr_squash` + Owner Gate | Support non-`main` default branch `custom` + baseline prompt |
| Watch 2 | `oahcom/rmc-sandbox-connector` | L1 / 3 (pending admin audit) | `single_pr_squash` + Owner Gate | Verify activity & access via `oahcom` admin account |

---

## 10. Phased Delivery & PR Sequencing

- **Pre-merge coordination:** Land in-flight PRs (`aimba-release-train#491/#493/#494/#498`, `vm43-ops#201`) before cutting Phase 1 implementation PRs (note: `#493` expands `repo_profile.py` to ~909 lines and adds `main_sync_compliance`, which Phase 1A must preserve while isolating v2 logic in `_repo_profile_v2.py`).
- **Phase 1 (Control Plane — 5 atomic PRs):** (1A) `repo_profile` v2 (in `_repo_profile_v2.py`, keeping `< 1,000` lines + `#493` `main_sync_compliance` compat) + `owner_scope_roster` v3 + fix all 4 parameterless `load_required_checks()` sites (`release_train_locking.py:210,415` & `release_train_stages.py:74,145`) + shared `_governance_path_guard.py` (primary gate in `_release_train_auto_merge.py` & `release_train_selection.py` open-PR selection, with admin-approved `release/* -> main` promotion pass-through) + fix legacy test-hygiene issue in `scripts/ci/test_release_train_split_compat.py:26-31` (commit `51ddf70` / PR `#350` silently skipped `pr_owner_gate.py`; split into explicit 5-module `<600` check + explicit `pr_owner_gate.py` line-budget assertion with zero silent `continue`); (1B) HMAC v2 (table-rebuild migration with `repo` composite unique index + `hmac_version`) + de-hardcode `A–K` & AMBA noise; (1C) `_single_pr_owner_gate.py` (reusing `_governance_path_guard.py`) + SQLite lease eval slot table (`eval_slots.sqlite3`) + `repo_baseline` digest; (1D) multi-repo OIDC strict Reusable Workflow trigger (`workflow_ref`/`ref` `token_pr`, `claims["sha"] == payload.github_sha` vs PR `head.sha`, SQLite `oidc_jti_replay.sqlite3`) + same-UID real subprocess `SIGTERM` CI tests + `--ensure-locks-all` + `--run-all-single-pr`; (1E) Reusable CI scripts & 3 SHA-pinned Reusable Workflows (deriving all identity strictly from `github.*`).
- **Phase 2 (Host Runtime + 4 Pilot Repos, linked to `vm43-ops#205`):** Deploy multi-repo `provenance-verifier`, standalone OIDC trigger daemon, `aimba-release-train-turbo@.service` (2 batch repos only) + 1 unified `aimba-release-train-single-pr.service/.timer` (all 7 single-PR repos) + `aimba-lock-watchdog.service` (`--ensure-locks-all`), multi-repo `aimba-pr-preflight-stamp`, `svc-deploy` cgroup-drain + cycle-output gate, unified `sync_repo_baselines.py`, and validate both `daily_batch_ff` (`AiMemoryBrainArchitecture`, `AiMemoryBrain`) and `single_pr_squash + Owner Gate` (`aimba-release-train`, `chatgpt-session-ops`).
- **Phase 3 (Remaining 6 Core Active Repos: 5 business repos + `vm43-ops` pre-review-only, total 4 + 6 = 10):** Batch 1 (`ai-memory-adapter`, `vm43-ops` pre-review-only); Batch 2 (`auto-swicth-ip`, `9router`, `mc-decision-knowledge`, `opencode-supervisor` with CI bootstrap); update `docs/RELEASE_TRAIN_MANUAL.{zh-CN,en}.md` and `vm43-ops/docs/OPS_GUIDE.md`.

---

## 11. Independent Adversarial Reviews & v1.2 Consistency Postmortem

### 11.1 Local PC Gemini Adversarial Review Record & Revisions

- **Reviewer Channel:** Local PC Gemini Bridge (`127.0.0.1:3399`, `account=mo85500628@gmail.com`, `host=local`, `model=Neon`, `mode=task`, zero `nhong`/108 usage, session URL: `https://gemini.google.com/app/dd2c3801c7cc47b8`).
- **Initial Verdict:** `REVISE_BEFORE_IMPL` (5 P0, 3 P1, 3 P2 findings).
- **Resolutions Incorporated:**
  1. **P0-1 (OIDC direct-workflow bypass & missing `sha`/`aud`/`jti`):** Removed `pull_request` direct in-repo workflow fallback; mandated 40-char SHA-pinned Reusable Workflow, distinct `aud`, `claims["sha"]`, `jti` anti-replay store, and deriving `repo`/`pr`/`sha` strictly from `github.*` context.
  2. **P0-2 (Cross-UID `-pgid` reaping failure & `flock` FD inheritance leak):** Replaced non-root `-pgid` reliance with systemd `KillMode=control-group` (plus optional transient scope `cgroup.kill`); replaced raw `flock` eval slots with SQLite lease slot table `/var/lib/aimba-release-train/eval_slots.sqlite3`; mandated `O_CLOEXEC` + `close_fds=True`.
  3. **P0-3 (SQLite unique key collision & `SIGKILL` orphaned reservations):** Mandated table-rebuild migration with composite unique index including `repo` + `hmac_version`; added `lease_expires_at` auto-reclamation to all attempt reservations.
  4. **P0-4 (`vm43-ops` soft-switch trust boundary):** Enforced physical credential-level zero-write isolation for `oahcom/vm43-ops` (separate read-only + PR-comment token).
  5. **P0-5 (Self-weakening governance PR loop):** Added unbypassable `protected_governance_paths` auto-merge block covering `release-owners.json`, `.ai/owners/**`, `main-required-contexts.json`, `.github/workflows/**`, and core control-plane train modules.
  6. **P1-1 & P2-1 (23+ systemd unit sprawl & `svc-deploy` cascade timeouts):** Collapsed 7 single-PR repos onto 1 unified reconciler timer + event-driven OIDC; scoped `svc-deploy` cycle probes to the deployed unit without LLM slot contention.
  7. **P1-2 (Public repo visibility & `repo-baselines` directory note):** Documented that private repos keep their custom prompts/topology in their own private `origin/main`, and `/var/lib/so-mcp/repo-baselines` reuses the existing read-only sync mount with zero business SQLite tables in `so-mcp`.

### 11.2 Independent Cold-Start Subagent Audit & v1.2 Consistency Postmortem

- **Findings:** The first independent cold-start subagent audit caught 6 internal/cross-issue inconsistencies left over from v1.1 (stale `flock` eval slot references, unlayered `PGID` vs. `KillMode=control-group` scope, deprecated per-repo template unit left in `vm43-ops#205`, `RepoProfile` v2 nested-vs-flat `baseline` conflict plus stale `gemini_receipts` fields under `owner_gate_and_review_evidence`, `chatgpt-session-ops` breaker path drift from legacy `_2f` to `__`, and pilot/remaining repo count mismatches + missing in-flight PR `#498`), 2 wrong `vm43-ops` line references (`opt/provenance-verifier/config.py:14,41-42` and `bin/aimba-pr-preflight-stamp:65,68,75,103,604`), and 1 pre-existing weakened test assertion (`test_release_train_split_compat.py:26-31`, commit `51ddf70` silently skipping `pr_owner_gate.py`).
- **Root Cause & Process Closure:** When v1.1 incorporated Gemini's adversarial review, only the primary design sections were updated without a full-document keyword sweep, cross-issue sync, or live-profile path check. v1.2 closes all 6 inconsistencies and both line references, schedules the `test_release_train_split_compat.py` fix in Phase 1A, synchronizes `#496` and `vm43-ops#205`, rebases onto latest `origin/main`, and institutes an automated full-doc + cross-issue keyword consistency check before every doc commit.

### 11.3 Second Independent Cold-Start Subagent Re-Audit & v1.3 Closure

- **Re-Audit Outcome & New Findings:** The second cold-start subagent independently verified all 21 cross-repo source line citations and CI Run `51951563024` (`1772+42 passed, 926 subtests, skipped=0`), confirming 100% closure of v1.1's 6 inconsistencies and 2 line references, while surfacing 2 P1 design gaps and 3 P2 details (plus live inspection showing in-flight PR `#493` expands `repo_profile.py` to ~909 lines with `main_sync_compliance`):
  1. **P1-1 (`protected_governance_paths` omitted from `daily_batch_ff`):** Extracted shared `_governance_path_guard.py` enforced across both `daily_batch_ff` and `single_pr_squash`.
  2. **P1-2 (OIDC `token_pr` extraction & `claims["sha"]` semantics under pinned 40-char SHA Reusable Workflows):** Switched `token_pr` extraction from `job_workflow_ref` (`owner_gate_http_trigger.py:193-198`) to `claims["workflow_ref"]` + `claims["ref"]`, and explicitly separated `claims["sha"] == payload.github_sha` (`pull_request` temporary merge commit SHA) from authoritative GitHub API PR `head.sha`, preventing 100% false-`403` failures in live runs.
  3. **P2-1/2/3 (`jti` SQLite persistence, full 9 live `chatgpt-session-ops` checks, `#493` coordination, and `#496` comment refresh):** Persisted `jti` anti-replay in SQLite; restored all 9 live `required_ci.checks` in the `zh-CN.md` §4.1 sample; documented `_repo_profile_v2.py` isolation for `< 1,000`-line compliance alongside `#493`'s `main_sync_compliance`; synced `#496`, `vm43-ops#205`, and posted a fresh `#496` progress comment.

### 11.4 Third Independent Cold-Start Subagent Re-Audit & v1.4 Source-Chain Closure

- **Re-Audit Outcome & New Findings:** The third cold-start subagent verified 100% accuracy across all 21 cross-repo source line citations and CI Run `51953267937` (`1772+42 passed, 926 subtests, skipped=0`), while uncovering 3 P1 source-chain gaps (and our follow-up repo-wide grep identified all 4 parameterless `load_required_checks()` call sites):
  1. **P1-1 (`provenance-verifier.service` cross-UID sandbox write conflict):** `vm43-ops:systemd/provenance-verifier.service:8-9,20,27` runs as `User=so-mcp` under `ProtectSystem=strict` and cannot write `root`-owned `/var/lib/aimba-release-train/oidc_jti_replay.sqlite3`. v1.4 removes the shared-path option entirely and mandates `StateDirectory=provenance-verifier` writing exclusively to `/var/lib/provenance-verifier/oidc_jti_replay.sqlite3`.
  2. **P1-2 (`_governance_path_guard.py` primary boundary & promotion deadlock in `daily_batch_ff`):** `pr_owner_gate.py:537` auto-squashes PRs into `release/YYYY-MM-DD` via `_release_train_auto_merge.py`. v1.4 places the primary hard gate at all automated merge/integration entrypoints (`_release_train_auto_merge.py`, `release_train_selection.py` open-PR selection, and `release_train_single_pr.py`) while explicitly allowing admin-manually-approved governance commits on `release/*` to promote to `main`.
  3. **P1-3 (Remaining parameterless `load_required_checks()` sites):** Exhaustive repo-wide grep found 4 total parameterless call sites (`release_train_locking.py:210,415` and `release_train_stages.py:74,145`); v1.4 schedules all 4 for Phase 1A remediation.
- **Root Cause & Process Closure:** All 3 gaps resulted from incremental v1.3 edits without verifying systemd `User=`/`ProtectSystem=` sandboxes, tracing the full two-stage `PR -> release/* -> main` flow, or running repo-wide grep for all call sites of `load_required_checks`. Future architecture/code revisions enforce all three checks upfront.


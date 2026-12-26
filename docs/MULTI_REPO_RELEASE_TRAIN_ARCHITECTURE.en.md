# Multi-Repo Unified Release Train & AMBA Governance Rollout Architecture

> **中文对应文档 / Chinese counterpart:** [MULTI_REPO_RELEASE_TRAIN_ARCHITECTURE.zh-CN.md](MULTI_REPO_RELEASE_TRAIN_ARCHITECTURE.zh-CN.md)
>
> - **Master Requirement Issue:** `oahcom/aimba-release-train#496`
> - **Linked Host Runtime Issue:** `oahcom/vm43-ops#205`
> - **Design Status:** [Architecture v1.6 (Adversarially reviewed by local PC Gemini + five independent cold-start subagent cross-3-repo audits; closes `owner_approval_attestations.sqlite3` `journal_mode=DELETE` retention + `_owner_approval_hmac.py:303` POSIX lock fix & AST guard hardening, `vm43-ops:ops-manifest.json:120` retirement & zero-conflict `8794` cutover + `#181` `CAP_SETUID`/9 `ReadWritePaths`/single-PR fault isolation, `pre_review_only` read-only token routing, tight per-file line budgets & misclassified test-helper reclamation, `require_eleven_questions` semantics fix, all remaining `origin/main` hardcodings, and strict 1:1 bilingual parity) / Not merged to `main`, zero production runtime changes]
> - **Baseline Anchors (2026-12-26):**
>   - `oahcom/aimba-release-train` `origin/main`: `e8984131f23beeba0bfc214d37138862718a33ae` (includes `#497`, `#499`, `#501`, `#502`)
>   - `oahcom/vm43-ops` `origin/main`: `de249497a930b47aac5f774ea1fb92e9a7d8afc9`

---

## 1. Background, [Production Baseline], and L0 Non-Negotiable Invariants

### 1.1 [Production Baseline] Inventory
Although `#320` and `oahcom/vm43-ops#160` established `oahcom/aimba-release-train` as the single unified release train with `scripts/ci/repo_profile.py` and 3 checked-in profiles, the complete AMBA governance pipeline (Owner Gate, Stage 1 -> Stage 2 blind review, OIDC trigger, provenance verification, baseline digest, and isolated runtime state) remains single-tenant to AMBA:

1. **Active Profiles Today:**
   - `oahcom/AiMemoryBrainArchitecture` (`enabled: true`): `daily_batch_ff` + 11 Owners (A–K) + `aimba_digest` + Turbo daemon.
   - `oahcom/chatgpt-session-ops` (`enabled: true`): `single_pr_squash` + 2x2 `gemini_receipts` only + `so-mcp` deploy circuit breaker (no Owner Gate, no OIDC trigger).
   - `oahcom/aimba-release-train` (`enabled: false`): `single_pr_squash` + no review evidence gate.
2. **Seven Source-Verified Single-Tenant Blockers & Live Hazards:**
   - **Hardcoded Owner Letters & Roster:** `owner_scope_roster.py:84-87` (v2 mandates `"J"`/`"K"`, L333 hardcodes `B–K`), `_owner_approval_hmac.py:47,370` (`^[A-K]$`), `release_train_receipt_ledger.py:67-68,222` (`[A-K]`), `owner_verdict.py:67,387,738-764,1445` (hardcoded `chatgpt-session-contract-v2.zh-CN.md`, `owner[ \t]+[a-k]` conflict regex + AMBA default fallback), `_owner_approval_stage.py:140,143,183,211,230` (hardcoded global contract path, `Owner B–K`, and AMBA-specific legacy noise exemptions `AID-2027-018` / `Work Item manifest schema`).
   - **Merge Mode / Review Gate Coupling:** `repo_profile.py:215-253` forces `single_pr_squash` to use `gemini_receipts` only and forbids `owner_gate_and_review_evidence` and `require_linked_issue`.
   - **Single-Tenant State, Sync Repo, CleanupWAL & Baseline Paths:** `owner_gate_state.py:667` (`pr_owner_gate_attempts.json`), `_release_train_integrated_conflict_guard.py:21` (`integrated_conflict_replay_state.json`), `_release_train_turbo_lifecycle.py:347-351` & `_release_train_turbo_helpers.py:544,582-583` (shared `/var/lib/aimba-release-train/aimba-sync-repo` with concurrent `git remote set-url origin` clobber), `_release_train_promotion_split_helpers.py:223-238,321-330,502-559` (shared `pending-cleanup/` with `CleanupWAL` omitting `"repo"`, risking cross-repo crash GC), and `release_train_turbo.py:164` / `chatgpt_eval_dispatch.py:64,184` / `release_train_preflight.py:24` bind to a single `/var/lib/aimba/baseline_digest.md`, `mirror.git`, and `status.json`.
   - **Single-Repo OIDC Trigger Gateway & Single-PR Dispatch Breakpoints:** `owner_gate_http_trigger.py:75,94,111,195,249,346,363-367,388` holds a single `allowed_repository` and single `self.attempt_state_path`, lacks a `__main__` CLI entrypoint, and runs embedded inside AMBA Turbo on `127.0.0.1:8794`; its `owner_gate_state.py:253-265` (`is_eligible_release_pr`) hardcodes `RELEASE_BRANCH_RE.fullmatch(base_ref)` (rejecting 100% of `main`-targeted PRs for all 7 single-PR repos and `vm43-ops`); and `vm43-ops:opt/aimba-release-train/run_from_main.sh:60-66` allowlists only `release_train.py|release_train_turbo.py`.
   - **Cross-Repo `required_ci` Fallback Bug & `origin/main` Hardcoding:** All 9 non-test `load_required_checks()` sites — 4 parameterless (`release_train_locking.py:210,415`, `release_train_stages.py:74,145`) plus 5 `repo_root` sites (`_release_train_auto_merge.py:759`, `_release_train_turbo_helpers.py:656`, `release_train_main_sync.py:879`, `release_train_preflight.py:303`, `release_train_stages.py:222`); internally `release_train_common.py:571-588` raises `RuntimeError` on `inline_checks` repos lacking `main-required-contexts.json`, and `release_train_selection.py:56,92,96,130,172` & `release_train_github.py:570` retain AMBA-specific `REQUIRED_CHECKS` defaults/fallbacks; related hardcoding exists in `pr_preflight_cli.py:398,872` (`DEFAULT_CONFIG_PATH`) and across 6 `main`/`origin/main` modules (`_pr_owner_gate_dispatch.py:517,522,532`, `release_train_locking.py:204,251,423`, `release_train_convergence_evidence.py:133,234,265`, `release_train_convergence_runner.py:441`, `release_train_main_sync.py:863,941`, `release_train_promotion_split.py:89,380,435`).
   - **Missing Explicit `repo` Binding in HMAC v1, Live Raw `os.open` POSIX Lock Bug, & PR Gate Drift:** `_owner_approval_hmac.py:51-55,338-351` omits `repo` from both the table and HMAC payload; worse, `_owner_approval_hmac.py:303` (commit `9ba9c44` / PR `#440`) executes raw `os.open(str(att_db), ...)` + `os.close(fd)` inside `_open_attestation_db_rw`, bypassing `test_release_train_sqlite_posix_lock_guard.py:40-66` because `att_db` is absent from its static variable-name allowlist, which releases all in-process SQLite `fcntl(F_SETLK)` locks under multi-threaded OIDC execution; meanwhile `release_train_pr_gate.py:254-276` omits `repo` and `github_sha` from `/v1/provenance/verify` POST payloads, L175-179 still blocks Gemini receipts, and L201-202 retains a dead unconditional self-recursion function `_attach_supersedes_and_body_sha` (commit `e227356c`, PR `#414`).
   - **Host Runtime Single-Tenant Bottlenecks & Live `ops-manifest.json` Constraints (`oahcom/vm43-ops`):** `opt/provenance-verifier/config.py:14,41-42` (65 lines total) allows one repository while `server.py:210` discards `verify_token` `claims` and `provenance.py:891,906,966,981` uses `config.allowed_repository`, `bin/aimba-pr-preflight-stamp:65,68,75,103,604` allowlists AMBA only, `systemd/aimba-lock-watchdog.service:29` hardcodes 3 repos, and `opt/aimba-release-train/run_from_main.sh:60-66` allowlists only 2 entrypoints; moreover, `vm43-ops:ops-manifest.json:120` `retired_files` currently lists `/etc/systemd/system/aimba-owner-gate-trigger.service` (from commit `b38ca0f8` / `#192,#194`), `aimba-release-train-turbo.service:47-52` occupies `127.0.0.1:8794` (probed by `lib/aimba_turbo_deploy_gate.py:614-623` when `AIMBA_OWNER_GATE_HTTP_TRIGGER_ENABLED=1`), and `aimba-release-train-cso.service` (`ops-manifest.json:39-40,104,115`) intentionally omits `User=root` (commit `08955b51` / `#181` preserving `CAP_SETUID`) and requires 9 `ReadWritePaths` (L21).

### 1.2 L0 Non-Negotiable Invariants (Inheriting `#320`, `#353`, `vm43-ops#160`)
1. **Unidirectional Acyclic Trust Chain DAG:** `[root/sudo manual approval] -> oahcom/vm43-ops -> oahcom/aimba-release-train -> all active product repositories`.
2. **Zero Auto-Merge & Zero Lock Mutation for `oahcom/vm43-ops`:** `FORBIDDEN_AUTO_MERGE_REPOS = frozenset({"oahcom/vm43-ops"})` stays hardcoded and non-configurable; `vm43-ops` permits read-only PR Owner Gate pre-review comments only.
3. **No Auto-Rollback in `aimba-release-train-turbo`:** Rollbacks happen via GitHub `main` revert + `svc-deploy` re-materializing immutable snapshots.
4. **Narrow Contract Between `vm43-ops` and `aimba-release-train`:** Host deploy gates enforce generic systemd process invariants + versioned `[aimba-health-v1]` telemetry only, never internal train log internals.
5. **Transport-Only Boundary for `chatgpt-session-ops` (`so-mcp`):** Zero business control-plane SQLite tables and zero local circuit breakers.
6. **Do Not Roll Out AMBA Pure-Architecture Domain Gates to Code Repos:** Exclude `GOV-DOC-001/002` document metadata, `AID-2026-*` Work Item manifests/blob pins, `BMCP conformance`, `pure-arch-guard`, and the 24 memory-brain architecture invariants.
7. **Anti-Over-Engineering & Hygiene:** New production files strictly `< 1,000` lines; zero raw `os.open/os.close` on SQLite DB/`-wal`/`-shm`/`-journal` files; all runtime parameters must be bounded environment variables (fail-closed); daemon completion requires busy-state restart cgroup drain + real business cycle log output.

### 1.3 Core Terminology Glossary

| Term | Plain-Language Definition |
| :--- | :--- |
| **Fail-Closed** | Reject and fail explicitly on missing config, out-of-bounds values, timeouts, or verification errors; never silently downgrade or fall back to permissive defaults. |
| **OIDC / `aud` / `jti` / `workflow_ref` / `job_workflow_ref`** | Short-lived RS256 JWT issued by GitHub Actions: `aud` scopes target endpoint audience; `jti` is a unique anti-replay ID; `workflow_ref` identifies caller workflow & PR ref; `job_workflow_ref` identifies the executed 40-char SHA-pinned Reusable Workflow. |
| **`claims["sha"]` vs. `head.sha`** | Under `pull_request`, OIDC `claims["sha"]` is GitHub's temporary merge commit SHA (`github.sha`), whereas `head.sha` is the PR source branch tip commit SHA (`github.event.pull_request.head.sha`) — never conflate them. |
| **HMAC Domain Separation** | Bind schema version and `repo` slug into the HMAC-SHA256 payload so attestations from Repo A cannot replay onto Repo B. |
| **SQLite `journal_mode=DELETE` vs. `WAL` + `BEGIN IMMEDIATE`** | `DELETE` deletes rollback journals on commit with zero `-shm/-wal` files, letting non-root processes safely read `mode=ro` without directory write rights (used by `owner_approval_attestations.sqlite3`); `WAL` allows same-UID concurrent reads/writes with `BEGIN IMMEDIATE` preventing lock-upgrade deadlocks (used by single-UID `eval_slots.sqlite3` and per-UID `oidc_jti_replay.sqlite3`). |
| **POSIX `fcntl(F_SETLK)` Process-Level Lock Release Trap** | On Linux, POSIX byte-range locks are bound to `(process, inode)`: closing *any* raw FD opened via `os.open` on a SQLite DB releases ALL locks held by every SQLite connection in that process, risking corruption or `SIGBUS` under concurrency. |
| **`flock` / `O_CLOEXEC` / `PGID` / `KillMode=control-group`** | `flock` is a kernel file lock (`O_CLOEXEC` prevents FD inheritance); `PGID` reaps same-UID child trees only, while cross-UID or `setsid()` daemon trees are atomically zeroed by Linux cgroup (`KillMode=control-group`). |
| **`CleanupWAL`** | Crash-safe Write-Ahead Log recording temporary directories and staging remote branches before execution so post-`SIGKILL` startup GC reaps orphans idempotently. |
| **SLOC / CC / Ratchet** | Source Lines of Code (non-empty/non-comment) and Cyclomatic Complexity; a ratchet (`complexity-budget.json` and per-file line caps) enforces non-increasing upper bounds in CI. |
| **`daily_batch_ff` vs. `single_pr_squash`** | Daily batching onto `release/YYYY-MM-DD` with Fast-Forward promotion to `main` vs. direct per-PR Squash merge to `main`. |
| **11 Questions (`AIMBA_ELEVEN_QUESTIONS_AUDIT`) vs. 12 Questions (`CORE_TWELVE_QUESTIONS`)** | Both govern **Owner reviews/replies** (NOT PR bodies): `require_eleven_questions` toggles mandatory machine validation (`release_train_eleven_questions.py:23-50`) of the `Q1–Q11` audit block inside **Owner approval replies**; `CORE_TWELVE_QUESTIONS` (`_owner_approval_stage.py:163-173`) is the prompt-embedded review checklist guiding Owner inspection (explicitly "no mechanical fill-in required"). |

---

## 2. Seven Autonomous Architectural Decisions (Result, Rationale, and All Options)

| # | Decision Topic | All Options Considered | Decision | Rationale |
| :-: | :--- | :--- | :--- | :--- |
| D1 | Active repository scope | A. All 30 repos indiscriminately (29 visible to current token via `gh repo list oahcom` + 1 inaccessible private repo `rmc-sandbox-connector`)<br>B. Only 9 repos in `repo-baselines.json`<br>C. 10 core active repos + 2 watch repos (incl. `rmc-sandbox-connector`), exclude 18 (`10+2+18=30`) | **Option C** | The 18 excluded repos are dormant, empty, disposable labs, or unmodified forks; private active repo `opencode-supervisor` is added |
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
    OGT -->|"AIMBA_PRE_REVIEW_ONLY_GH_TOKEN\n(zero write, pre_review_only=true)"| VM43

    ART <-->|"SQLite lease eval slots\n/var/lib/aimba-release-train/eval_slots.sqlite3"| Eval["Gemini Bridge (3394/3393) + so-mcp ChatGPT fallback"]
    PV -->|"Read-only SQLite authorizer"| DB["/var/lib/so-mcp/work-items.sqlite3\n+ receipts.sqlite3"]
    ART -->|"HMAC v2 (DELETE + flock, with repo column)"| AttDB["/var/lib/aimba-release-train/owner-attestations/\nowner_approval_attestations.sqlite3"]
    Sync["repo-baselines-sync.timer"] -->|"Atomic per-repo digest"| BL["/var/lib/so-mcp/repo-baselines/<owner>/<repo>/baseline_digest.json"]
    Single -->|"Optional post_merge_deploy"| Deploy["sudo /usr/local/sbin/svc-deploy <service>\nBusy-restart cgroup drain + cycle output assertion"]
```

### Trust & Isolation Boundaries
1. **Hard Credential & Code-Routing Isolation:** `so-mcp` holds read-only PATs only (`/etc/so-mcp/repo-baselines-sync.env`); Owner HMAC keys (`/etc/aimba/owner-approval-hmac.key`) and Ed25519 private keys (`/etc/aimba-owner-gate/signing.key`) remain `0400/0600 root:root`, reachable by non-root callers only through `aimba-pr-preflight-stamp`; **the main release-train GitHub token/App MUST have zero `contents:write`/`administration:write` permissions on `oahcom/vm43-ops`**, enforced in code via `RepoProfile.github_auth_mode = "readonly_comment_only"` + dedicated `AIMBA_PRE_REVIEW_ONLY_GH_TOKEN` (validated non-empty and byte-distinct from primary `GH_TOKEN`, else Fail-Closed), routed through `resolve_repo_github_token` to `build_github_git_env`/`GitHubCLI`/`ensure_managed_target_repo`, while unconditionally suppressing all write side effects (`_default_rerun_failed_pr_gate`/`_default_remove_retry_label`/`auto_squash_merge`/`lock_branch`/`reconcile_integration_release_protection`) when `pre_review_only: true`.
2. **State Isolation & Lease Reclamation:** Each repo owns dedicated `lock_file`, `<lock_file>.tx.json`, `status-<slug>.json`, `attempts-<slug>.json`, `integrated-conflict-<slug>.json`, `sync_repo_dir` (`/var/lib/aimba-release-train/sync-repos/<slug>`), `pending_cleanup_dir` (`/var/lib/aimba-release-train/pending-cleanup/<slug>`, with `"repo"` persisted in `CleanupWAL`), `circuit_breaker_path` (retaining legacy `_2f` path for `oahcom/chatgpt-session-ops`; new repos use `circuit-open-<slug>.json`), and `mirror-<slug>.git`, enforced for global uniqueness in `load_all_repo_profiles()`; all attempt reservations and global eval slots carry `lease_expires_at` timestamps; **OIDC `jti` anti-replay SQLite stores are physically split by service UID & systemd sandbox** (`root` 8794 -> `/var/lib/aimba-release-train/oidc_jti_replay.sqlite3`; `so-mcp` 8793 via `StateDirectory=provenance-verifier` -> `/var/lib/provenance-verifier/oidc_jti_replay.sqlite3`); `owner_approval_attestations.sqlite3` retains **`journal_mode=DELETE`** (`0644` file + `0755` dir + `_attestation_file_lock`) so non-root `ubuntu` processes can safely read via `pr_preflight_cli.py:331` `open_readonly_sqlite`.
3. **Anti-Self-Weakening & Tamper-Proof Loading:** Per-repo `release-owners.json`, Owner prompts, and required CI files are always loaded from `origin/<default_branch>` via `git show`; Reusable Workflows are pinned to 40-char commit SHAs and **never trust caller `inputs` for `repo`/`pr`/`sha`** (all derived from `github.*`); an unbypassable shared **`_governance_path_guard.py` (`protected_governance_paths`) gate** is enforced at **all automated merge/integration entrypoints** — (1) `scripts/ci/_release_train_auto_merge.py` (`daily_batch_ff` PR -> `release/YYYY-MM-DD`), (2) `scripts/ci/release_train_selection.py` (open-PR selection), and (3) `scripts/ci/release_train_single_pr.py` (`single_pr_squash` PR -> `main`) — blocking auto-merge on governance/workflow/core-engine changes while allowing admin-manually-approved governance commits on `release/YYYY-MM-DD` to promote cleanly to `main`.

---

## 4. Core Configuration Schemas (Fail-Closed)

### 4.1 `RepoProfile` Schema v2 (`scripts/ci/config/repo-profiles/<owner>__<repo>.json`)
- Supports both `schema_version: 1` (migration period) and `schema_version: 2` (multi-repo standard); rejects unknown keys, symlinks, and relative paths.
- **Key Additions & Decoupling:**
  1. Decouples `single_pr_squash` from `gemini_receipts`, permitting `provider: "owner_gate_and_review_evidence"` and `require_linked_issue: true | false`. Enforces a **Fail-Closed mutual-exclusion invariant**: when `review_gate.provider == "owner_gate_and_review_evidence"`, `clean_review_rounds == 0`, `reviews_per_round == 0`, and `gemini_hmac_key_path is null` are mandatory (matching production `oahcom__AiMemoryBrainArchitecture.json:18-20`), otherwise `RepoProfileError` is raised.
  2. Adds `pre_review_only: bool` (default `false`) and `github_auth_mode: "default" | "readonly_comment_only"` (default `"default"`): valid only when `enabled: false`, `pre_review_only: true`, `github_auth_mode: "readonly_comment_only"`, and `governance_flags.auto_squash_merge: false` (used by `oahcom/vm43-ops`).
  3. Extends `review_gate` flatly (preserving backward compatibility with existing `repo_profile.py:58` `review_gate.baseline_mode`) with `owners_config_source` (`"target_origin_main"` | `"control_plane"`), `non_blocking_baseline_noise: list[str]`, `baseline_digest_path` (`/var/lib/so-mcp/repo-baselines/<owner>/<repo>/baseline_digest.json`), and `baseline_max_age_seconds` (`[60, 86400]`); adds `oidc_trigger` and 7 globally unique `state_isolation` paths (`lock_file`, `status_file`, `attempt_state_file`, `integrated_conflict_state_file`, `git_mirror_path`, `sync_repo_dir`, `pending_cleanup_dir`); retains legacy `_2f` `circuit_breaker_path` for `oahcom/chatgpt-session-ops` while new repos use `circuit-open-<slug>.json`.
  4. Adds trimmed, **100% control-plane-consumed** `governance_flags`: `{ "require_eleven_questions": true, "auto_squash_merge": true }` — `require_eleven_questions` is consumed by `release_train_evidence.py` / `owner_verdict.py` / `release_train_eleven_questions.py:23-50` to toggle mandatory `AIMBA_ELEVEN_QUESTIONS_AUDIT` (`Q1–Q11`) machine validation on **Owner approval replies** (distinct from the prompt-embedded `CORE_TWELVE_QUESTIONS` checklist at `_owner_approval_stage.py:163-173`); `auto_squash_merge` is consumed by `_release_train_auto_merge.py` / `pr_owner_gate.py` (forced `false` when `pre_review_only: true`); zero consumer-less flags (bilingual doc parity remains a target-repo CI check).

```json
{
  "schema_version": 2,
  "repo": "oahcom/chatgpt-session-ops",
  "enabled": true,
  "pre_review_only": false,
  "github_auth_mode": "default",
  "default_branch": "main",
  "merge_strategy": {
    "mode": "single_pr_squash",
    "target_branch_pattern": "^main$",
    "max_diff_bytes": 28672,
    "max_commits_per_batch": 1,
    "require_linked_issue": false
  },
  "review_gate": {
    "provider": "owner_gate_and_review_evidence",
    "owners_config_source": "target_origin_main",
    "owners_config_path": "scripts/ci/config/release-owners.json",
    "eval_provider": "gemini_with_chatgpt_fallback",
    "require_review_evidence": true,
    "clean_review_rounds": 0,
    "reviews_per_round": 0,
    "gemini_hmac_key_path": null,
    "baseline_mode": "repo_baseline",
    "baseline_digest_path": "/var/lib/so-mcp/repo-baselines/oahcom/chatgpt-session-ops/baseline_digest.json",
    "baseline_max_age_seconds": 3600,
    "trusted_logins": ["oahcom", "oahcom0831-design"],
    "allow_chatgpt_fallback": true,
    "non_blocking_baseline_noise": []
  },
  "oidc_trigger": {
    "enabled": true,
    "caller_workflow_path": ".github/workflows/owner-gate-oidc-trigger.yml",
    "reusable_workflow_ref_prefix": "oahcom/aimba-release-train/.github/workflows/reusable-owner-gate-oidc.yml@"
  },
  "governance_flags": {
    "require_eleven_questions": true,
    "auto_squash_merge": true
  },
  "required_ci": {
    "source": "inline_checks",
    "file_path": null,
    "checks": [
      {"context": "cross-repository contract (pinned MA)", "app_id": 15368},
      {"context": "e2e against real memory-stdio (legacy v0.1; no capability coverage)", "app_id": 15368},
      {"context": "IPv6 transition SSRF security (Python 3.11)", "app_id": 15368},
      {"context": "IPv6 transition SSRF security (Python 3.12)", "app_id": 15368},
      {"context": "IPv6 transition SSRF security (Python 3.14)", "app_id": 15368},
      {"context": "real MCP SDK integration", "app_id": 15368},
      {"context": "tools/tests guards", "app_id": 15368},
      {"context": "unit tests", "app_id": 15368},
      {"context": "Windows Memory Adapter client", "app_id": 15368}
    ]
  },
  "branch_protection": {
    "lock_main": true,
    "watchdog_enabled": true,
    "strict_status_checks": false,
    "enforce_admins": true,
    "allow_force_pushes": false,
    "allow_deletions": false,
    "required_linear_history": false,
    "required_conversation_resolution": false,
    "reconcile_daily_release_branches": false
  },
  "post_merge_deploy": {
    "deploy_service": "so-mcp",
    "circuit_breaker_path": "/var/lib/aimba-release-train/circuit-open-oahcom_2fchatgpt-session-ops.json",
    "deploy_unit_globs": ["deploy/**/*.service", "deploy/**/*.timer", "deploy/**/*.socket", "deploy/**/*.conf"],
    "lockfile_globs": ["**/Cargo.lock", "**/package-lock.json", "**/poetry.lock", "**/uv.lock", "**/yarn.lock", "**/pnpm-lock.yaml"]
  },
  "state_isolation": {
    "lock_file": "/var/lib/aimba-release-train/release-train-oahcom__chatgpt-session-ops.lock",
    "status_file": "/var/lib/aimba-release-train/status-oahcom__chatgpt-session-ops.json",
    "attempt_state_file": "/var/lib/aimba-release-train/attempts-oahcom__chatgpt-session-ops.json",
    "integrated_conflict_state_file": "/var/lib/aimba-release-train/integrated-conflict-oahcom__chatgpt-session-ops.json",
    "git_mirror_path": "/var/lib/aimba-release-train/mirrors/oahcom__chatgpt-session-ops.git",
    "sync_repo_dir": "/var/lib/aimba-release-train/sync-repos/oahcom__chatgpt-session-ops",
    "pending_cleanup_dir": "/var/lib/aimba-release-train/pending-cleanup/oahcom__chatgpt-session-ops"
  },
  "hotfix_priority": {
    "enabled": true,
    "label": "priority:p0-hotfix",
    "trusted_only": true
  }
}
```

### 4.2 `release-owners.json` Schema v3 (`origin/<default_branch>:scripts/ci/config/release-owners.json`)
- Backward-compatible with v1/v2; all new repos use `schema_version: 3`.
- **Fail-Closed Validation Rules:**
  - `repo` (required): must match the target repository slug verbatim.
  - `chief_owner` (required): must exist in `owners` with `is_chief_owner === true` (exactly one chief owner).
  - `owners`: cardinality in `[2, 16]` (at least 1 chief + 1 Stage 1 owner); **no hardcoded requirement for `"J"` or `"K"`**.
  - **Strict Owner ID Lexicon:** `^[A-Z][A-Z0-9_]{0,15}$`, rejecting reserved tokens `{"ALL", "NONE", "AUTO", "UNKNOWN", "BATCH_BLOCK"}`.
  - `global_contract_source`: `"control_plane"` (default, referencing the new shared `14-ai-development/prompts/global/session-contract-multi-repo-v1.zh-CN.md` while replacing hardcoded `chatgpt-session-contract-v2.zh-CN.md` at `_owner_approval_stage.py:140` & `owner_verdict.py:67` with AMBA fallback) or `"target_repo"`; every owner `prompt_path` must be a safe relative path existing in `origin/<default_branch>`.

---

## 5. Control Plane Refactoring Map (`oahcom/aimba-release-train`)

Strictly preserves every live static line-budget and complexity ratchet — beyond `scripts/ci/config/complexity-budget.json` (`test_release_train_cc_split.py:222-294`: `prod_file_count = 79/79` zero file headroom, `prod_total_sloc = 42643/42690` on `e8984131`, `owner_verdict.py = 1737/1737`, `owner_gate_state.py = 1573/1573`, `.rglob("*.py")` scanning all `scripts/ci/` subdirs), Phase 1 must obey the tighter **per-file line caps** in `test_release_train_split_compat.py:15-31,83-86` and `test_release_train_cc_split.py:254-269`:
- `< 600` lines: `release_train.py` **599/600** (1L headroom), `release_train_selection.py` **598/600** (2L), `release_train_github.py` 587/600 (~597/600 post-PR `#503` consolidating `#498`), `release_train_evidence.py` 467/600 (~598/600 post-`#503` consolidating `#491`); `<= 350` lines: `publish_review_evidence.py` 341/350 (~348/350 post-`#503` consolidating `#491`);
- `< 800` lines: `_pr_owner_gate_dispatch.py` **797/800** (3L), `release_train_turbo.py` 764/800 (~790/800 post-`#503` consolidating `#494`), `pr_owner_gate.py` **699/800** (~750/800 post-`#503` consolidating `#494`);
- `< 1,000` lines: `pr_preflight_cli.py` **983/1000** (17L), `release_train_main_sync.py` 969/1000 (~984/1000 post-`#503` consolidating `#493`), `release_train_preflight.py` (~908/1000 post-`#503`), `repo_profile.py` (~847/1000 post-`#503` adding `sync_pr_compliance`, with `complexity-budget.json` `prod_total_sloc = 44791`).

**Budget, Ratchet, & Test-Hygiene Governance:**
1. Place reusable repo-side CI scripts in top-level **`scripts/reusable/`** (outside `scripts/ci/` budget, with its own `< 1,000`-line and CC `<= 25` guard);
2. Reclaim budget upfront in Phase 1A by renaming misclassified test-only **`scripts/ci/pr_preflight_receipt_reuse_helpers.py`** (320L, 0 prod importers, 16 test importers) -> `scripts/ci/_test_pr_preflight_receipt_reuse_helpers.py` (**reclaims 1 prod file + ~280 prod SLOC**) alongside `test_git_gh_helpers_support.py` -> `_test_git_gh_helpers_support.py`;
3. Restrict 1–3L-headroom files (`release_train.py`, `release_train_selection.py`, `_pr_owner_gate_dispatch.py`) to 1-line delegations into 4 new control-plane helper modules (`_repo_profile_v2.py`, `_governance_path_guard.py`, `_single_pr_owner_gate.py`, `_eval_concurrency_pool.py`); Phase 1A adds net `+3` production files (`+4` new minus `1` reclaimed -> `79 -> 82`), so updating `complexity-budget.json` totals is a planned, explicitly reviewed Phase 1A step while never relaxing `< 600`/`< 800`/`< 1,000` lines, `max_function_cc <= 25`, or `max_function_depth <= 5`;
4. Honest fix for `test_release_train_split_compat.py:26-31`: remove the silent `if name == "pr_owner_gate.py": continue` bypass, align the `< 600` tuple to the 5 `< 600` modules (keeping the 6-module acyclic DAG check intact), and rely on `test_release_train_cc_split.py:259` (`< 800`) as the authoritative cap for `pr_owner_gate.py`.

| Module / New Submodule | Refactoring Scope & Invariants |
| :--- | :--- |
| `repo_profile.py` + `_repo_profile_v2.py` | Split v2 validation, `github_auth_mode` / `AIMBA_PRE_REVIEW_ONLY_GH_TOKEN` checks, `repo_baseline` checks, and cross-profile collision checks across all 7 `state_isolation` paths into `_repo_profile_v2.py` (keeping `repo_profile.py` and `release_train_preflight.py` `< 1,000` lines with PR `#503` `sync_pr_compliance` compat); decouple `single_pr_squash` from `gemini_receipts`; retain non-configurable `FORBIDDEN_AUTO_MERGE_REPOS` + `pre_review_only`; add shared `resolve_repo_github_token(repo, profile, env)`. |
| `owner_scope_roster.py`, `pr_preflight_cli.py`, `_pr_owner_gate_dispatch.py` & new `14-ai-development/prompts/global/session-contract-multi-repo-v1.zh-CN.md` | Support Schema v3 (drop hardcoded `J`/`K`, enforce Owner ID regex + `repo` match); dynamic Stage 1 roster headers; create shared global contract and replace hardcoded paths at `_owner_approval_stage.py:140` & `owner_verdict.py:67` (with AMBA fallback); stop `pr_preflight_cli.py:398,872` from defaulting to control-plane `DEFAULT_CONFIG_PATH` on non-AMBA repos; replace hardcoded `main`/`origin/main` at `_pr_owner_gate_dispatch.py:517,522,532` (3L headroom, delegated to helper) with `profile.default_branch` and `resolve_repo_github_token`. |
| `_owner_approval_hmac.py` & `test_release_train_sqlite_posix_lock_guard.py` | **Retain `journal_mode=DELETE` + fix live raw `os.open` bug + upgrade to HMAC v2 + atomic table rebuild:** (1) **keep `journal_mode=DELETE`** (`0644` file + `0755` dir + `_attestation_file_lock` + `_ATTESTATION_WRITE_LOCK` + `busy_timeout=15000`) so non-root `ubuntu` (`pr_preflight_cli.py:331`) can read `mode=ro` without `OperationalError`; (2) **remove live `_owner_approval_hmac.py:303` raw `os.open(str(att_db))` + `os.close(fd)`** (replace with `os.lstat` symlink check inside `_attestation_file_lock` + `sqlite3.connect` + `os.chmod(att_db, 0o644)` after `lstat` verification, never opening/closing a second FD on the DB inode) and harden `test_release_train_sqlite_posix_lock_guard.py:40-66` to cover `*att_db*`/`*attestation*` plus any variable passed to `sqlite3.connect`/`open_readonly_sqlite`; (3) **preserve `session_id TEXT PRIMARY KEY NOT NULL`** (globally unique; never weaken to `(repo, session_id)`), add `repo TEXT NOT NULL` + `hmac_version INTEGER NOT NULL DEFAULT 1` + index `idx_owner_att_repo_sha_owner_tag(repo, release_sha, owner, approval_tag)`, executing pre-migration atomic backup + single `BEGIN IMMEDIATE` transaction (`CREATE TABLE ..._v2` -> backfill AMBA rows with `hmac_version=1` -> verify row count & checksum -> `DROP TRIGGER`/`DROP TABLE`/`RENAME` -> recreate `BEFORE UPDATE`/`BEFORE DELETE` triggers + index -> `COMMIT`, full rollback on error); (4) add `AIMBA_OWNER_HMAC_V1_AMBA_CUTOFF_ISO` (v1 accepted only for AMBA `created_at < cutoff`; new writes use `hmac_version=2` binding `norm_repo`) and thread explicit non-empty `repo: str` through `maybe_record_owner_approval_attestation_from_dispatch` (L454) -> `record_owner_approval_attestation` / `verify_owner_approval_attestation`; widen `_OWNER_ID_RE` to `^[A-Z][A-Z0-9_]{0,15}$`. |
| `owner_verdict.py`, `owner_gate_state.py`, `_owner_approval_stage.py`, `release_train_receipt_ledger.py`, `release_train_eleven_questions.py` | Generalize Owner ID matching while keeping zero-headroom legacy files flat (`owner_verdict.py <= 1737`, `owner_gate_state.py <= 1573`); update `owner_gate_state.py:253-265` (`is_eligible_release_pr`) to validate `baseRefName` against `profile.merge_strategy.target_branch_pattern`; inject `non_blocking_baseline_noise` from `RepoProfile`; wire `profile.governance_flags.require_eleven_questions` into `release_train_eleven_questions.py` / `owner_verdict.py` / `release_train_evidence.py` for Owner-reply 11Q validation; require non-empty `repo` binding in SQLite verification and receipt reuse; add `lease_expires_at` to all attempt reservations. |
| `release_train_single_pr.py` + `_release_train_auto_merge.py` + `_single_pr_owner_gate.py` + shared `_governance_path_guard.py` | **Primary auto-merge boundary across both modes:** wire shared `_governance_path_guard.py` into both `_release_train_auto_merge.py:apply_auto_squash_merge_for_action` (`pr_owner_gate.py:537`) and `release_train_single_pr.py`; honor `profile.governance_flags.auto_squash_merge` (forced `false` for `pre_review_only`); in `single_pr_squash`, chain `_governance_path_guard.py` + `AIMBA_REVIEW_EVIDENCE` V2 + Stage 1->2 Owner Gate + Ed25519 receipt verification before atomic unlock/squash/relock + optional `svc-deploy` (refusing to launch `svc-deploy` `timeout=300s` at `release_train_single_pr.py:550` when remaining cycle budget `< 360s`) + circuit breaker. |
| `release_train.py`, `release_train_locking.py`, `release_train_selection.py`, `release_train_stages.py`, `release_train_main_sync.py`, `release_train_promotion_split.py`, `release_train_convergence_*.py`, `_release_train_promotion_split_helpers.py` | **Fix all 9 `load_required_checks()` sites, `REQUIRED_CHECKS` defaults, & all 6 `origin/main` hardcoding modules:** pass `profile` + `repo_root` across all 9 non-test sites (4 parameterless: `release_train_locking.py:210,415`, `release_train_stages.py:74,145`; 5 `repo_root` sites: `_release_train_auto_merge.py:759`, `_release_train_turbo_helpers.py:656`, `release_train_main_sync.py:879`, `release_train_preflight.py:303`, `release_train_stages.py:222`); return `profile.required_ci.checks` directly for `inline_checks` and remove AMBA `REQUIRED_CHECKS` defaults/fallbacks at `release_train_selection.py:56,92,96,130,172` & `release_train_github.py:570`; parameterize `default_branch` at `release_train_locking.py:204,251,423`, `release_train_convergence_evidence.py:133,234,265`, `release_train_convergence_runner.py:441`, `release_train_main_sync.py:863,941`, and `release_train_promotion_split.py:89,380,435`; **isolate `CleanupWAL` per repo** (`_release_train_promotion_split_helpers.py:223-238,321-330,502-559`); add 1-line delegations in `release_train.py` (599/600) for `--ensure-locks-all` and `--run-all-single-pr` (round-robin rotation, per-repo `try/except` & timeout slicing, aggregate non-zero exit). |
| `chatgpt_eval_dispatch.py`, `release_train_turbo.py`, `release_train_preflight.py` + `_eval_concurrency_pool.py` | Support per-repo `/var/lib/so-mcp/repo-baselines/<owner>/<repo>/baseline_digest.json` under `repo_baseline` mode; keep `release_train_preflight.py:297-309` (`--ci-contract-check`) backward-compatible with AMBA defaults while adding `list_all_profiles()` schema & 7-path uniqueness checks; use SQLite lease slot table `/var/lib/aimba-release-train/eval_slots.sqlite3` (`WAL` + `BEGIN IMMEDIATE` + `lease_expires_at` + FIFO), with `O_CLOEXEC` + `close_fds=True` on remaining `flock` FDs. |
| `owner_gate_http_trigger.py` & `release_train_pr_gate.py` | **Standalone multi-repo OIDC trigger routing & `pre_review_only` write suppression:** load `repo-profiles/*.json`; add `if __name__ == "__main__"` CLI emitting `[aimba-health-v1]` `state=ready`; dynamically resolve per-repo `attempt_state_file`, `sync_repo_dir`, and `resolve_repo_github_token`; suppress `_default_rerun_failed_pr_gate`/`_default_remove_retry_label`/`auto_squash_merge` when `pre_review_only: true`; enforce strict OIDC (pinned 40-char SHA `job_workflow_ref`, `claims["workflow_ref"]` + `claims["ref"]` -> `token_pr`, distinct `aud`, `claims["sha"] == payload.github_sha` separated from PR `head.sha`, SQLite `/var/lib/aimba-release-train/oidc_jti_replay.sqlite3`); `ShutdownSignalGuard` reusing `AIMBA_OWNER_GATE_HTTP_STOP_GRACE_SECONDS` + systemd `KillMode=control-group`. **Update `release_train_pr_gate.py`:** add `repo` + `github_sha` at L254-276, remove obsolete `GEMINI_REMOTE_VERIFIER_UNSUPPORTED` block at L175-190 (and upgrade `test_release_train_gemini_evidence.py:603` & `test_release_train_gemini_receipt_security.py:300` to positive remote Gemini verification tests), and **delete dead infinite-recursion function `_attach_supersedes_and_body_sha` at L201-202** (commit `e227356c`, PR `#414`). |
| Reusable CI Suite (top-level `scripts/reusable/` + `.github/workflows/reusable-*.yml`) | Extract 6 de-hardcoded repo-side gate scripts from AMBA into top-level `scripts/reusable/` (outside `scripts/ci/` budget) and publish 3 SHA-pinned Reusable Workflows (`reusable-pr-release-gate.yml`, `reusable-owner-gate-oidc.yml`, `reusable-baseline-digest.yml`) deriving `repo`/`pr`/`sha` strictly from `github.*` context. |

---

## 6. Host Runtime & Baseline Sync Design (`oahcom/vm43-ops` + `oahcom/chatgpt-session-ops`)

1. **Multi-Repo `opt/provenance-verifier/`** (aligned with `vm43-ops#124`): Add `PROVENANCE_ALLOWED_REPOSITORIES_FILE` JSON allowlist with backward compatibility; pass `verify_token` `claims` from `server.py:210` into `verify_provenance(payload, config, claims=claims)` (replacing single-repo `config.allowed_repository` at `provenance.py:891,906,966,981`); enforce distinct `aud`, dual-claim `workflow_ref` + pinned 40-char SHA `job_workflow_ref`, `claims["repository"] == payload.repo`, and `claims["sha"] == payload.github_sha` (separated from PR `head.sha`); add `StateDirectory=provenance-verifier` to `systemd/provenance-verifier.service` (`User=so-mcp`, `Group=so-mcp`, `ProtectSystem=strict`) so its SQLite `jti` anti-replay store writes exclusively to `/var/lib/provenance-verifier/oidc_jti_replay.sqlite3` (`WAL + busy_timeout=15000 + BEGIN IMMEDIATE`), never touching `root`-owned `/var/lib/aimba-release-train/` or `/var/lib/so-mcp/`. **Zero-downtime rollout:** land client `release_train_pr_gate.py` first, then deploy multi-repo `provenance-verifier`.
2. **Trimmed 5-Group Systemd Units, Legacy `ops-manifest.json` Retirement Cleanup, & Zero-Conflict Port `8794` Cutover (honoring `#353`):**
   - Add `owner_gate_http_trigger.py` to `opt/aimba-release-train/run_from_main.sh:60-66` `ENTRYPOINT` allowlist.
   - **Resolve `ops-manifest.json:120` `retired_files` conflict:** commit `b38ca0f8` (`#192/#194`) retired `/etc/systemd/system/aimba-owner-gate-trigger.service`; Phase 2 MUST remove it from `retired_files` (keeping `/opt/owner-gate-trigger/*` retired because the new standalone unit invokes `run_from_main.sh` with `AIMBA_RELEASE_TRAIN_ENTRYPOINT=owner_gate_http_trigger.py`).
   - **Zero-Conflict Port `127.0.0.1:8794` Cutover & Legacy Unit Retirement Sequence:**
     - **Step A (Release embedded `8794`):** Set `AIMBA_OWNER_GATE_HTTP_TRIGGER_ENABLED=0` on `aimba-release-train-turbo.service` (and `aimba-release-train-turbo@.service`; `lib/aimba_turbo_deploy_gate.py:614-625` cleanly skips the embedded `8794` probe) -> restart turbo -> verify via `ss -tlnp` that `127.0.0.1:8794` is released.
     - **Step B (Start standalone `8794`):** Enable & start `systemd/aimba-owner-gate-trigger.service` (`User=root`, `UMask=0077`, `ProtectSystem=strict`, `KillMode=control-group`, `TimeoutStopSec=60`, `ReadWritePaths=/var/lib/aimba-release-train /var/lib/so-mcp`, writing `/var/lib/aimba-release-train/oidc_jti_replay.sqlite3`, with `AIMBA_PRE_REVIEW_ONLY_GH_TOKEN` in `/etc/aimba-owner-gate/env`) -> pass `svc-deploy` Profile B gate (cgroup zero + `[aimba-health-v1]` `state=ready` + `GET 127.0.0.1:8794/healthz == 200`); zero edits to `etc/nginx/conf.d/so-mcp-domain.conf`.
     - **Step C (Stop-old -> start-new template/single-PR switch & retire old units):** Transition `aimba-release-train-turbo.service` -> `aimba-release-train-turbo@oahcom__AiMemoryBrainArchitecture.service` (template `turbo@` used only for 2 `daily_batch_ff` repos: AMBA, `AiMemoryBrain`) and `aimba-release-train-cso.{service,timer}` -> unified `aimba-release-train-single-pr.{service,timer}`; move the 3 retired units into `ops-manifest.json` `retired_files`, replace `aimba-release-train-cso.timer` in `enabled_timers` with `aimba-release-train-single-pr.timer`, and update `managed_dropin_dirs` for 0-drift `check-drift.sh`. **Atomic rollback:** `git checkout <prev_sha>` in `/opt/prod-repos/vm43-ops` + `sudo ./apply.sh`.
   - **`systemd/aimba-release-train-single-pr.service` Permissions & Anti-Starvation Contract:** Inherit `aimba-release-train-cso.service` (commit `08955b51` / `#181`): **omit `User=root`** to preserve `CAP_SETUID` for `svc-deploy`, preserve all 9 `ReadWritePaths` from `aimba-release-train-cso.service:21` (`/var/lib/aimba-release-train /var/lib/svc-deploy /var/lib/so-mcp /srv/chatgpt-session-ops-source /srv/chatgpt-session-ops /srv/ai-memory-adapter-source /etc/so-mcp -/run/svc-deploy /run/lock`), raise `TimeoutStartSec=2400`, and enforce `AIMBA_SINGLE_PR_CYCLE_BUDGET_SECONDS=1800` + `AIMBA_SINGLE_PR_PER_REPO_TIMEOUT_SECONDS=480` with rotating round-robin order, per-repo fault isolation, and a `< 360s` remaining-budget guard before launching `svc-deploy`.
   - `systemd/aimba-lock-watchdog.service` executes `run_from_main.sh --ensure-locks-all`.
   - Update `bin/svc-deploy` allowlist and `lib/aimba_turbo_deploy_gate.py` dual-profile daemon gate.
3. **Multi-Repo `bin/aimba-pr-preflight-stamp`:** Expand `ALLOWED_REPOS` map with per-repo `sync-repo`, `attempts-<slug>.json`, and `<owner>/<repo>/baseline_digest.json` isolation while keeping `root`-only HMAC key boundaries and no-symlink checks.
4. **Unified Baseline Digest Sync (`chatgpt-session-ops:scripts/sync_repo_baselines.py` + `vm43-ops:etc/so-mcp/repo-baselines.json`):** Add `oahcom/opencode-supervisor` and reuse `_safe_repo_dest` (`sync_repo_baselines.py:362-378`) to atomically emit `/var/lib/so-mcp/repo-baselines/<owner>/<repo>/baseline_digest.json`; expand SSRF allowlist (`sync_repo_baselines.py:50-51,116`) minimally to allow fixed host `api.github.com` (HTTPS-only, `_NoRedirectHandler`) strictly for read-only commit SHA lookup.

### 6.1 Bounded Runtime Environment Variables (Fail-Closed, Reusing Existing Contracts)

| Env Variable | Component | Default | Valid Bounds | Purpose |
| :--- | :--- | :---: | :---: | :--- |
| `AIMBA_GLOBAL_EVAL_MAX_CONCURRENCY` | Control plane | `3` | int `[1, 8]` | Global cross-repo SQLite lease LLM evaluation slot cap (`/var/lib/aimba-release-train/eval_slots.sqlite3`) |
| `AIMBA_EVAL_SLOT_WAIT_TIMEOUT_SECONDS` | Control plane | `180` | int `[10, 1800]` | Max wait to acquire an eval slot |
| `AIMBA_OWNER_HMAC_V1_AMBA_CUTOFF_ISO` | `_owner_approval_hmac` | Phase 1B deploy UTC timestamp | strict ISO-8601 UTC string | Historical AMBA `hmac_version=1` read-only cutoff (all new writes enforce v2 binding `norm_repo`) |
| `AIMBA_PRE_REVIEW_ONLY_GH_TOKEN` | `owner-gate-trigger` / `pre_review_only` repos | none (required) | non-empty & byte-distinct from primary `GH_TOKEN` (Fail-Closed) | Dedicated read-only + PR-comment token for `github_auth_mode == "readonly_comment_only"` repos (`oahcom/vm43-ops`) |
| `AIMBA_OWNER_GATE_HTTP_STOP_GRACE_SECONDS` | `owner-gate-trigger` (reuses `_release_train_turbo_lifecycle.py:38`) | `25.0` | float `[1.0, 120.0]` | Bounded `SIGTERM` worker drain grace |
| `AIMBA_OWNER_GATE_HTTP_MAX_WORKERS` | `owner-gate-trigger` | `4` | int `[1, 16]` | HTTP trigger worker thread count |
| `AIMBA_OWNER_GATE_HTTP_MAX_QUEUE` | `owner-gate-trigger` | `64` | int `[4, 256]` | In-memory queue cap (`429` when full) |
| `AIMBA_OWNER_GATE_MAX_PRS_PER_CYCLE` | Train / single-PR | `2` (high: `10`) | int `[1, 50]` | Per-cycle candidate PR cap |
| `AIMBA_SINGLE_PR_CYCLE_BUDGET_SECONDS` | `single-pr` reconciler | `1800` | int `[300, 3600]` | Total cycle budget for `--run-all-single-pr` (`< TimeoutStartSec=2400`; `< 360s` remaining blocks `svc-deploy`) |
| `AIMBA_SINGLE_PR_PER_REPO_TIMEOUT_SECONDS` | `single-pr` reconciler | `480` | int `[60, 1200]` | Per-repo timeout slice in `--run-all-single-pr` (prevents tail starvation) |
| `AIMBA_BASELINE_MAX_AGE_SECONDS` | `eval_dispatch` / `turbo` | `3600` | int `[60, 86400]` | Max baseline digest age |
| `AIMBA_CHILD_TERMINATE_GRACE_SECONDS` | `signal_guard` | `3` | float `[0.5, 30.0]` | Same-UID child process-group (`PGID`) `SIGTERM` -> `SIGKILL` escalation grace (cross-UID / `setsid()` reaped by systemd `KillMode=control-group`) |
| `SVC_DEPLOY_TURBO_TELEMETRY_WAIT_SECONDS` | `vm43-ops:svc-deploy` (reuses `aimba_turbo_deploy_gate.py:8-24`) | `3600` | int `[1, 14400]` | `turbo@*.service` max wait for real `[aimba-health-v1]` `cycle_ok` (preserves PR `#199` 3600s real-cycle bound) |
| `SVC_DEPLOY_HTTP_TRIGGER_READY_WAIT_SECONDS` | `vm43-ops:svc-deploy` (HTTP daemon profile) | `60` | int `[10, 300]` | `aimba-owner-gate-trigger.service` max wait for cgroup drain + `[aimba-health-v1]` `state=ready` + `127.0.0.1:8794/healthz` HTTP `200` |

---

## 7. Adversarial Self-Critique (5 Failure Axes + Built-In Defenses & Residual Blind Spots)

| Axis | Failure / Attack Scenario | Built-In First-Version Defense |
| :--- | :--- | :--- |
| **1. Busy-State Restarts & Cutover** | (a) `aimba-owner-gate-trigger` or `turbo@<slug>` restarted mid-flight or `SIGKILL`ed leaving stuck reservations; (b) Phase 2 port `8794` collision with `aimba-release-train-turbo.service:47-52` or self-deletion by `ops-manifest.json:120` `retired_files`; (c) 7-repo serial `single-pr.service` hitting `TimeoutStartSec` `SIGKILL` mid-`svc-deploy` | (a) `ShutdownSignalGuard` (`503` + bounded drain) + `lease_expires_at` auto-reclamation + per-repo `<lock>.tx.json`; (b) remove `/etc/systemd/system/aimba-owner-gate-trigger.service` from `ops-manifest.json:120` `retired_files`, run Step A (disable embedded `8794` & verify release) -> Step B (start standalone `8794` & pass Profile B gate) -> Step C (stop-old/start-new & retire 3 legacy units), atomic rollback via `git checkout + ./apply.sh`; (c) `TimeoutStartSec=2400` + `1800s` cycle budget + `480s` per-repo slice + round-robin + `< 360s` guard blocking `svc-deploy`. |
| **2. Concurrency & Permission Conflicts** | (a) Switching `owner_approval_attestations.sqlite3` to `WAL` under `UMask=0077` breaks non-root `pr_preflight_cli.py:331` `mode=ro` reads; (b) live `_owner_approval_hmac.py:303` raw `os.open` releases in-process SQLite POSIX locks under multi-threaded OIDC; (c) table rebuild breaks immutability triggers or weakens `session_id` uniqueness; (d) shared `aimba-sync-repo` or `pending-cleanup/` clobber/cross-GC | (a) **Retain `journal_mode=DELETE`** (`0644`/`0755` + `_attestation_file_lock`) for safe non-root `mode=ro`; (b) remove raw `os.open/os.close` at `_owner_approval_hmac.py:303` and harden `test_release_train_sqlite_posix_lock_guard.py:40-66`; (c) keep `session_id TEXT PRIMARY KEY NOT NULL` + pre-migration backup + single `BEGIN IMMEDIATE` atomic table/trigger rebuild + `AIMBA_OWNER_HMAC_V1_AMBA_CUTOFF_ISO`; (d) SQLite lease `eval_slots.sqlite3` (`WAL`) + per-repo `sync_repo_dir`/`attempt_state_file`/`pending_cleanup_dir` + `"repo"` in `CleanupWAL`. |
| **3. Signals & Grandchild Trees** | 4-layer cross-UID process tree (`run_from_main.sh` -> `turbo`/`trigger` -> `so-mcp` -> `git`/`gh`) fails non-root `-pgid` with `EPERM`, or `setsid()` orphans escape | Never rely on non-root `-pgid` across UIDs: systemd `KillMode=control-group` + bounded `TimeoutStopSec` atomically zeroes the cgroup; same-UID children reaped via `run_cancellable_subprocess` + `close_fds=True` + `O_CLOEXEC`; `single-pr.service` inherits `#181` (omits `User=root`, keeps 9 `ReadWritePaths`). |
| **4. Bypass & Spoofing Vectors** | (a) In-repo `pull_request` OIDC bypass; (b) missing `aud`/`sha`/`jti` or cross-UID `jti` `EROFS/EACCES`; (c) self-weakening governance/workflow PRs; (d) soft-switch-only `vm43-ops` protection or `pre_review_only` write side effects (rerun/remove-label); (e) custom Owner ID prompt/verdict injection | (a)(b) Remove direct fallback; enforce 40-char SHA `job_workflow_ref` (`github.*` only), `workflow_ref`/`ref` `token_pr`, distinct `aud`, `claims["sha"] == payload.github_sha` vs. PR `head.sha`, per-UID SQLite `jti` stores (8794 `root` vs. 8793 `StateDirectory=provenance-verifier`); (c) shared `_governance_path_guard.py` at `_release_train_auto_merge.py` + `release_train_selection.py` + `release_train_single_pr.py`, passing admin-approved `release/* -> main`; (d) `github_auth_mode="readonly_comment_only"` + distinct `AIMBA_PRE_REVIEW_ONLY_GH_TOKEN` + code-level write suppression; (e) strict `^[A-Z][A-Z0-9_]{0,15}$` Owner IDs excluding reserved tokens. |
| **5. Control-Plane Bootstrap Deadlock** | `oahcom/aimba-release-train` self-merges a broken core train module | Core `scripts/ci/release_train*.py` / `repo_profile.py` edits hit `protected_governance_paths` (manual approval required); mandatory `ci-contract-check` + full pytest; 6 immutable historical snapshots in `run_from_main.sh` with manual revert SOP. |

### 7.1 Explicit Residual Blind Spots
1. **Admin Token Visibility:** Current `oahcom0831-design` token lacks `admin` scope on `oahcom/*` (cannot inspect live branch protection or access private `oahcom/rmc-sandbox-connector`); rollout requires an `oahcom` admin-scoped token.
2. **10-Repo Concurrency Quota Curve:** Real 5h/weekly quota burn and `vm43` memory peaks under 10 active repos must be calibrated via phased canary rollout (4 pilot repos: 2 `daily_batch_ff` + 2 `single_pr_squash` -> batches of 2–3).
3. **In-Flight PR & Branch Drift:** `chatgpt-session-ops` (4 open PRs live: `#710`/`#709`/`#702`/`#529`), `auto-swicth-ip`, and `9router` have pre-existing open PR backlogs or branch drift requiring per-repo reconciliation before enabling auto-merge.
4. **Live Reusable Workflow OIDC JWT Capture:** Exact `workflow_ref` / `job_workflow_ref` claim values under GitHub Actions `pull_request` + external Reusable Workflow must be verified with a real live workflow run during Phase 2 pilot onboarding.

---

## 8. Mandatory Automated Gate Contracts (CI Tests + Post-Deploy Assertions)

### 8.1 Mandatory CI Unit/Integration Tests (No Pure Mocks)
- Same-UID real subprocess/grandchild `SIGTERM` reaping (`PGID` zeroing) and SQLite lease eval slot (`eval_slots.sqlite3`) reclamation tests for `owner_gate_http_trigger` and multi-repo workers (cross-UID / `setsid()` production daemon trees are verified via systemd `KillMode=control-group` + §8.2 `svc-deploy` cgroup PID zeroing assertions).
- Busy-state interrupt -> lock/attempt rollback -> restart idempotent resume tests, plus `--run-all-single-pr` per-repo fault isolation, round-robin fairness, and `< 360s` remaining-budget guard blocking `svc-deploy`.
- Concurrent multi-repo `run_from_main.sh` immutable snapshot stress test + real SQLite tests for `owner_approval_attestations.sqlite3` (`journal_mode=DELETE` non-root `mode=ro` reads, atomic table/trigger rebuild preserving `session_id` primary key & `BEFORE UPDATE/DELETE` triggers, and `AIMBA_OWNER_HMAC_V1_AMBA_CUTOFF_ISO` enforcement).
- Cross-repo security negative & multi-repo routing tests: HMAC v2 cross-repo replay rejection, OIDC claim spoofing rejection (`403` on repo/`workflow_ref`/`ref`/non-pinned `job_workflow_ref`/`claims["sha"] != payload.github_sha` and per-UID SQLite `jti` replay across restart), `load_required_checks` across all 9 sites + all 6 `default_branch` modules, `vm43-ops` auto-merge/watchdog/auto-squash/`github_auth_mode`/missing-or-duplicate `AIMBA_PRE_REVIEW_ONLY_GH_TOKEN`/`pre_review_only` write-suppression rejection, `_governance_path_guard.py` across 3 entrypoints + admin-approved `release/* -> main` pass-through, `owner_gate_http_trigger.py` per-repo routing, `CleanupWAL` cross-repo GC isolation, and upgraded positive remote Gemini receipt verification tests (`test_release_train_gemini_evidence.py:603`, `test_release_train_gemini_receipt_security.py:300`).
- Hardened static guards: widened `test_release_train_sqlite_posix_lock_guard.py:40-66` (`*att_db*` + `sqlite3.connect`/`open_readonly_sqlite` argument tracking), honest `test_release_train_split_compat.py` (zero silent `continue`) + `test_release_train_cc_split.py` (`< 600`/`< 800`/`< 1,000` & `complexity-budget.json`), and extended `release_train_preflight.py:297-309` `--ci-contract-check`.

### 8.2 Mandatory Post-Deploy Automated Assertions (`vm43-ops:bin/svc-deploy` & `lib/aimba_turbo_deploy_gate.py`)
Two strict daemon gate profiles (reusing existing `SVC_DEPLOY_TURBO_*` allowlist; non-zero exit blocks deploy):
- **Profile A (`aimba-release-train-turbo@*.service`, preserving `lib/aimba_turbo_deploy_gate.py:8-24,590-625`):** enforce `SVC_DEPLOY_TURBO_REQUIRE_BUSY_RESTART=true`, zero historical cgroup PID drain, stable `MainPID`/`ActiveState == active`/`SubState == running`/`NRestarts == 0`/zero `PRIORITY <= 4` crashes over `SVC_DEPLOY_TURBO_STABLE_SECONDS=30`, real `[aimba-health-v1]` `cycle_ok` matching `expected_scripts_sha` within `SVC_DEPLOY_TURBO_TELEMETRY_WAIT_SECONDS=3600 [1, 14400]`, and post-`cycle_ok` zero-orphan cgroup recheck.
- **Profile B (`aimba-owner-gate-trigger.service`, standalone HTTP daemon profile):** zero historical cgroup PID drain, stable `MainPID`/`ActiveState == active`/`SubState == running`/`NRestarts == 0`/zero `PRIORITY <= 4` crashes, real `[aimba-health-v1]` `state=ready` matching `expected_scripts_sha`, and HTTP `200` on `GET http://127.0.0.1:8794/healthz` within `SVC_DEPLOY_HTTP_TRIGGER_READY_WAIT_SECONDS=60 [10, 300]` (without falsely requiring `pre_restart_proc_count > 1` or `cycle_ok`).

---

## 9. 10 Core Active Repos + 2 Watch Repos Adaptation Matrix

| # | Repository | Tier / Owners | Merge Mode | In-Repo Path Routing Skeleton | Prerequisite / Key Adaptation |
| :-: | :--- | :--- | :--- | :--- | :--- |
| 1 | `oahcom/AiMemoryBrainArchitecture` | L3 / 11 (A–K) | `daily_batch_ff` | Retain existing 14-layer doc + J/K routing | Upgrade Profile to v2; move AMBA noise exemptions into Profile |
| 2 | `oahcom/aimba-release-train` | L2 / 4 (`A` Chief, `B` train FSM/replay, `I` security/HMAC/OIDC, `K` test quality & simplicity) | `single_pr_squash` + Owner Gate | `scripts/ci/release_train*.py` -> `B`; `*_hmac*`/`*_sig*`/`*http_trigger*`/`*evidence*` -> `I`; `test_*`/`.github/` + code extensions -> `K` | Existing `pytest` CI; add 4 prompts + bootstrap recovery runbook |
| 3 | `oahcom/chatgpt-session-ops` | L2 / 5 (`A` Chief, `B` MCP/session lifecycle, `C` event stream/MA adapter, `I` auth/SSRF/SQLite security, `K` CI/deploy & simplicity) | `single_pr_squash` + Owner Gate + `so-mcp` deploy | `src/session_ops/mcp_server*`/`direct_client*` -> `B`; `event_*`/`memory_adapter*`/`work_items*` -> `C`; `mcp_auth*`/`network_security*`/`sqlite_security*`/`hardening/` -> `I`; `deploy/`/`tests/`/`.github/` -> `K` | 9 strong CI checks live; upgrade Profile + drain 4 open PRs (`#710`/`#709`/`#702`/`#529`) |
| 4 | `oahcom/AiMemoryBrain` | L3 / 11 (A–K Rust-adapted) | `daily_batch_ff` | Reuse AMBA 14-crate <-> B–I mapping + `scripts/`/`tests/`/`.github/` -> `J` + cross-cutting `K` | 8 workflows live; adapt prompts for Rust + `spec-lock` + daily `release/*` |
| 5 | `oahcom/ai-memory-adapter` | L2 / 4 (`A` Chief, `B` adapter/storage/context, `C` loop/scheduler, `I` authority/provenance/CI/simplicity) | `single_pr_squash` + Owner Gate | `src/adapter`/`storage`/`context` -> `B`; `src/loop_*`/`scheduler/` -> `C`; `src/authority`/`provenance.rs`/`.github/` -> `I` | 6 workflows live; pin required checks + branch protection |
| 6 | `oahcom/vm43-ops` (private) | L2 / 4 (`A` Chief, `B` systemd/svc-deploy, `I` sudoers/provenance/nginx security, `K` tests & simplicity) | **Pre-review only (`pre_review_only: true` + `readonly_comment_only`, zero auto-merge)** | `systemd/`/`bin/svc-*`/`opt/aimba-release-train/` -> `B`; `sudoers.d/`/`opt/provenance-verifier/`/`etc/nginx/` -> `I`; `tests/`/`.github/` -> `K` | 2 strong CI checks live; add 4 security prompts + dedicated read-only token + private OIDC trigger |
| 7 | `oahcom/auto-swicth-ip` | L2 / 4 (`A` Chief, `B` `asip/` scheduler FSM, `C` `deploy/` orchestration, `K` redaction/tests & simplicity) | `single_pr_squash` + Owner Gate | `asip/` -> `B`; `deploy/` -> `C`; `asip/redact.py`/`tests/`/`.github/` -> `K` | **Build baseline PR pytest/lint CI** + reconcile branch drift |
| 8 | `oahcom/9router` | L2 / 4 (`A` Chief, `B` `open-sse/`+`src/proxy.js`, `C` `src/app/`+`cli/`, `K` auth/build tests & simplicity) | `single_pr_squash` + Owner Gate | `open-sse/`/`src/proxy.js`/`src/sse/` -> `B`; `src/app/`/`cli/`/`bin/` -> `C`; `src/dashboardGuard.js`/`tests/`/`.github/` -> `K` | **Build PR lint/test/build CI** + reconcile `main`/`master-oa` drift |
| 9 | `oahcom/mc-decision-knowledge` | L1 / 3 (`A` Chief, `B` `knowledge/`/`schemas/`/`prompts/`, `K` `scripts/`/CI/simplicity) | `single_pr_squash` + Owner Gate | `knowledge/`/`schemas/`/`prompts/`/`sources/` -> `B`; `scripts/`/`.github/` -> `K` | **Build schema + pytest PR CI** + 3 prompts |
| 10 | `oahcom/opencode-supervisor` (private) | L1 / 3 (`A` Chief, `B` supervisor core, `K` security/tests & simplicity) | `single_pr_squash` + Owner Gate | Core source & `prompts/` -> `B`; `tests/`/`.github/` -> `K` | **Create `.ai/BASELINE_PROMPT.md` + pytest CI** + private token grant |
| Watch 1 | `oahcom/MCP-SuperAssistant-G` | L1 / 3 (optional) | `single_pr_squash` + Owner Gate | `chrome-extension/`/`packages/` -> `B`; `scripts/gemini-bridge/`/`.github/` -> `K` | Support non-`main` default branch `custom` + baseline prompt |
| Watch 2 | `oahcom/rmc-sandbox-connector` | L1 / 3 (pending admin audit) | `single_pr_squash` + Owner Gate | Connector & keepalive scripts -> `B`; tests/CI -> `K` | Verify activity & access via `oahcom` admin account |

---

## 10. Phased Delivery & PR Sequencing

- **Pre-merge coordination:** Prior in-flight PRs `#491/#493/#494/#498` have been consolidated into a single in-flight PR `#503` (`sync_pr_compliance`, `repo_profile.py` ~847/1000, `prod_total_sloc = 44791`, reinforcing keeping `_repo_profile_v2.py` split); coordinate landing `aimba-release-train#503` and `vm43-ops#201` before cutting Phase 1 PRs, obeying all tight per-file caps and `complexity-budget.json`.
- **Phase 1 (Control Plane — 5 atomic PRs):**
  - (1A) `repo_profile` v2 (`_repo_profile_v2.py` with `github_auth_mode` / `resolve_repo_github_token` / `sync_repo_dir` / `pending_cleanup_dir` / trimmed `governance_flags` + PR `#503` `sync_pr_compliance` compat) + `owner_scope_roster` v3 + new `14-ai-development/prompts/global/session-contract-multi-repo-v1.zh-CN.md` (replacing `_owner_approval_stage.py:140`/`owner_verdict.py:67`) + fix all 9 `load_required_checks()` sites, `REQUIRED_CHECKS` defaults, & all 6 `origin/main` modules (`pr_preflight_cli.py`, `_pr_owner_gate_dispatch.py:517,522,532`, `release_train_locking.py:204,251,423`, `release_train_convergence_*.py`, `release_train_main_sync.py:863,879,941`, `release_train_promotion_split.py:89,380,435`) + per-repo `CleanupWAL` + shared `_governance_path_guard.py` + extend `release_train_preflight.py:297-309` `--ci-contract-check` + 4 test/budget hygiene fixes (remove silent `continue` in `test_release_train_split_compat.py:26-31`, rename misclassified `pr_preflight_receipt_reuse_helpers.py` -> `_test_pr_preflight_receipt_reuse_helpers.py` reclaiming 1 prod file + ~280 SLOC, rename `test_git_gh_helpers_support.py` -> `_test_git_gh_helpers_support.py`, deduplicate 3 Track B env checks, and explicitly update `complexity-budget.json` net `+3` files);
  - (1B) `_owner_approval_hmac.py` (keep `journal_mode=DELETE`, fix L303 raw `os.open` POSIX lock bug, harden `test_release_train_sqlite_posix_lock_guard.py:40-66`, keep `session_id` unique PK + single `BEGIN IMMEDIATE` atomic table/trigger rebuild + `AIMBA_OWNER_HMAC_V1_AMBA_CUTOFF_ISO` + L454 `repo` param chain + HMAC v2 domain separation) + de-hardcode `A–K`, AMBA noise, and `require_eleven_questions` toggle (zero growth on legacy files);
  - (1C) `_single_pr_owner_gate.py` + `release_train_single_pr.py` (reusing `_governance_path_guard.py` + `< 360s` `svc-deploy` budget guard) + SQLite lease eval slot table (`eval_slots.sqlite3`) + `<owner>/<repo>/baseline_digest.json`;
  - (1D) standalone `owner_gate_http_trigger.py` CLI + `state=ready` + `is_eligible_release_pr` `target_branch_pattern` decoupling + per-repo `attempt_state_file`/`sync_repo_dir`/`AIMBA_PRE_REVIEW_ONLY_GH_TOKEN` + `pre_review_only` write suppression + strict OIDC (`workflow_ref`/`ref` `token_pr`, `claims["sha"] == payload.github_sha` vs. PR `head.sha`, SQLite `oidc_jti_replay.sqlite3`) + `release_train_pr_gate.py` (`repo`/`github_sha`, Gemini parity + update `test_release_train_gemini_evidence.py:603`/`test_release_train_gemini_receipt_security.py:300`, delete L201-202 dead infinite recursion) + same-UID `SIGTERM` CI tests + 1-line delegations in `release_train.py` for `--ensure-locks-all` & `--run-all-single-pr` (round-robin + per-repo isolation);
  - (1E) top-level `scripts/reusable/` CI scripts & 3 SHA-pinned Reusable Workflows (`github.*` only).
- **Phase 2 (Host Runtime + 4 Pilot Repos, linked to `vm43-ops#205`):** Zero-downtime sequence — release `release_train_pr_gate.py` client first, deploy multi-repo `provenance-verifier` (`server.py:210` `claims` pass-through + `StateDirectory=provenance-verifier`), add `owner_gate_http_trigger.py` to `run_from_main.sh:60-66` allowlist, remove `/etc/systemd/system/aimba-owner-gate-trigger.service` from `ops-manifest.json:120` `retired_files` and execute Step A->B->C zero-conflict `8794` cutover retiring `aimba-release-train-cso.{service,timer}` and non-templated `aimba-release-train-turbo.service`, deploy standalone `aimba-owner-gate-trigger.service` (with `AIMBA_PRE_REVIEW_ONLY_GH_TOKEN`), `aimba-release-train-turbo@.service` (2 batch repos only) + 1 unified `aimba-release-train-single-pr.service/.timer` (`#181` omitting `User=root`, keeping 9 `ReadWritePaths`, `TimeoutStartSec=2400`) + `aimba-lock-watchdog.service` (`--ensure-locks-all`), multi-repo `aimba-pr-preflight-stamp`, dual-profile `svc-deploy` gate, unified `sync_repo_baselines.py` (`<owner>/<repo>/baseline_digest.json` + fixed `api.github.com` SSRF allowlist), and validate all 4 pilot repos (`AiMemoryBrainArchitecture`, `AiMemoryBrain`, `aimba-release-train`, `chatgpt-session-ops`).
- **Phase 3 (Remaining 6 Core Active Repos: 5 business repos + `vm43-ops` pre-review-only, total 4 + 6 = 10):** Batch 1 (`ai-memory-adapter`, `vm43-ops` pre-review-only + `readonly_comment_only`); Batch 2 (`auto-swicth-ip`, `9router`, `mc-decision-knowledge`, `opencode-supervisor` with CI bootstrap); update `docs/RELEASE_TRAIN_MANUAL.{zh-CN,en}.md` and `vm43-ops/docs/OPS_GUIDE.md`.

---

## 11. Independent Adversarial Reviews & Iterative Consistency Postmortems

### 11.1 Local PC Gemini Adversarial Review Record & Revisions

- **Reviewer Channel:** Local PC Gemini Bridge (`127.0.0.1:3399`, `account=mo85500628@gmail.com`, `host=local`, `model=Neon`, `mode=task`, zero `nhong`/108 usage, session URL: `https://gemini.google.com/app/dd2c3801c7cc47b8`).
- **Initial Verdict:** `REVISE_BEFORE_IMPL` (5 P0, 3 P1, 3 P2 findings).
- **Resolutions Incorporated:** Removed direct in-repo `pull_request` OIDC fallback in favor of 40-char SHA Reusable Workflows (`github.*` only) + distinct `aud`/`sha`/`jti`; replaced cross-UID `-pgid` reliance with systemd `KillMode=control-group` and raw `flock` eval slots with SQLite lease slot table `eval_slots.sqlite3`; mandated table-rebuild migration + `lease_expires_at` reclamation; enforced credential-level zero-write isolation for `oahcom/vm43-ops`; added unbypassable `protected_governance_paths` auto-merge block; collapsed 23+ units to 5 core unit groups; documented public repo visibility & read-only `/var/lib/so-mcp/repo-baselines` reuse.

### 11.2 Independent Cold-Start Subagent Audit & v1.2 Consistency Postmortem

- **Findings:** First independent cold-start audit caught 6 internal/cross-issue inconsistencies left over from v1.1, 2 wrong `vm43-ops` line references (`opt/provenance-verifier/config.py:14,41-42`, `bin/aimba-pr-preflight-stamp:65,68,75,103,604`), and 1 pre-existing weakened test assertion (`test_release_train_split_compat.py:26-31`, commit `51ddf70`). Closed in v1.2 with automated full-doc + cross-issue keyword scans.

### 11.3 Second Independent Cold-Start Subagent Re-Audit & v1.3 Closure

- **Re-Audit Outcome & New Findings:** Verified all 21 cross-repo line citations and CI Run `51951563024` (`1772+42 passed, 926 subtests, skipped=0`); closed 2 P1s (`_governance_path_guard.py` across `daily_batch_ff`, pinned Reusable Workflow `workflow_ref`/`ref` `token_pr` & `claims["sha"]` vs. `head.sha` separation) and 3 P2s (`jti` SQLite persistence, all 9 live CSO CI checks, `#493` (now consolidated into PR `#503`) `sync_pr_compliance` coordination).

### 11.4 Third Independent Cold-Start Subagent Re-Audit & v1.4 Source-Chain Closure

- **Re-Audit Outcome & New Findings:** Verified all 21 cross-repo line citations and CI Run `51953267937` (`1772+42 passed, 926 subtests, skipped=0`); closed 3 P1s (split `provenance-verifier.service` `jti` store via `StateDirectory=provenance-verifier` under `User=so-mcp`/`ProtectSystem=strict`, wired `_governance_path_guard.py` primary boundary at `_release_train_auto_merge.py` + `release_train_selection.py` + `release_train_single_pr.py` with admin-approved `release/* -> main` pass-through, and enumerated all 4 parameterless `load_required_checks()` sites).

### 11.5 Fourth Independent Cold-Start Subagent End-to-End Audit & v1.5 Closure

- **Audit Outcome & Cross-Repo Verification:** Traced end-to-end call chains across all 3 repos and closed 2 P0s (`owner_gate_state.py:253-265` `RELEASE_BRANCH_RE` + shared `aimba-sync-repo`/`attempt_state_path` + `run_from_main.sh:60-66` allowlist; `CleanupWAL` missing `"repo"` & shared `pending-cleanup/`), 5 P1s (all 9 `load_required_checks()` sites, `release_train_pr_gate.py` <-> `provenance-verifier/server.py:210` contract & L201-202 dead recursion deletion, existing `AIMBA_OWNER_GATE_HTTP_STOP_GRACE_SECONDS`/`SVC_DEPLOY_TURBO_*` reuse + HTTP daemon gate profile, `complexity-budget.json` ratchet & `scripts/reusable/`, `sync_repo_baselines.py` two-level layout & `api.github.com` SSRF allowlist), and 2 P2s (rebase onto `8308cd86`, live CSO 4 open PRs, Glossary, 3 test-hygiene fixes).

### 11.6 Fifth Independent Cold-Start Subagent Penetration Audit & v1.6 Closure

- **Audit Outcome & Source Verification:** Following PR `#500` v1.5 green CI (`51958880343`, `1777+42 passed, skipped=0`), the fifth cold-start subagent penetrated all 3 repos, `vm43-ops` manifest history, all 143 test files, and per-file line-budget tests — verifying 52/53 citations while uncovering **2 P0 + 5 P1 + 3 P2** hazards (all independently source-verified and closed in v1.6):
  1. **P0-1 (`owner_approval_attestations.sqlite3` `DELETE` vs. `WAL` & live `_owner_approval_hmac.py:303` raw `os.open` bug escaping AST guard):** Traced commit `9ba9c44` (PR `#440`) confirming `journal_mode=DELETE` is required for non-root `ubuntu` `pr_preflight_cli.py:331` `mode=ro` reads, while L303 raw `os.open(str(att_db))` + `os.close` escaped `test_release_train_sqlite_posix_lock_guard.py:40-66` due to variable name `att_db`. v1.6 retains `DELETE`, removes L303 raw `os.open`, widens the AST guard (`*att_db*` + `sqlite3.connect`/`open_readonly_sqlite` argument tracking), preserves `session_id` globally unique PK with single `BEGIN IMMEDIATE` atomic table/trigger rebuild, and specifies `AIMBA_OWNER_HMAC_V1_AMBA_CUTOFF_ISO` + L454 `repo` parameter chain.
  2. **P0-2 (`vm43-ops:ops-manifest.json:120` `retired_files` conflict, `8794` cutover, `cso`/`turbo` retirement, & `#181` permissions/timeout isolation):** Traced commits `b38ca0f8` (`#192/#194`) and `08955b51` (`#181`); v1.6 codifies removing `/etc/systemd/system/aimba-owner-gate-trigger.service` from `retired_files`, Step A->B->C zero-conflict `8794` cutover & retirement of 3 legacy units, and `aimba-release-train-single-pr.service` omitting `User=root`, preserving 9 `ReadWritePaths`, raising `TimeoutStartSec=2400`, round-robin per-repo isolation, and `< 360s` `svc-deploy` budget guard.
  3. **P1-1 through P1-5:** Added `github_auth_mode="readonly_comment_only"` + `AIMBA_PRE_REVIEW_ONLY_GH_TOKEN` + `resolve_repo_github_token` + `pre_review_only` write suppression; enumerated all tight per-file line caps (`599/600`, `598/600`, `797/800`, `699/800`), specified honest removal of `test_release_train_split_compat.py:26-31` `continue`, and reclaimed 1 prod file + ~280 SLOC by renaming `pr_preflight_receipt_reuse_helpers.py`; corrected `require_eleven_questions` semantics to Owner-reply 11Q machine validation and removed consumer-less `bilingual_sync_required`; enumerated all 6 remaining `origin/main` modules, new global contract file replacing `_owner_approval_stage.py:140`/`owner_verdict.py:67`, `REQUIRED_CHECKS` default cleanup, `--ci-contract-check` extension, and 2 Gemini legacy negative test upgrades.
  4. **P2:** Fixed `release_train_main_sync.py:884 -> 879`; clarified D1 `29` visible + `1` inaccessible private = `30` repos; achieved strict 1:1 `en.md`/`zh-CN.md` parity (full `§4.1` JSON sample, `§7` 5-axis table, `§9` path-routing column); instituted an automated pre-commit `file:line` citation verifier script.

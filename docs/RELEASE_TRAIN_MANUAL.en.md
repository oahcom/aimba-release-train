# Release Train Manual (Usage, Operations, Parameters & Troubleshooting)

This document is the practical usage and operations manual for `oahcom/aimba-release-train`, covering: **how to board the train, how production runs, how parameters work, how to diagnose stalled cycles from logs, and non-negotiable operational guardrails**.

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

## 3. Daily Production Operations & Troubleshooting Commands (`vm-43-ubuntu`)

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

## 4. Core Environment Variables and Practical Impact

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

## 5. Common Blocker Logs & Troubleshooting Playbook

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

## 6. Production Pitfalls & Non-Negotiable Guardrails (with Source Locations)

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

## 7. Operational Red-Lines (Strictly Prohibited)

1. **Never bypass branch protection**: Never force-push `refs/heads/main`, never permanently disable `lock_branch` outside authorized workflows, and never skip CI or Owner gates.
2. **Never hand-edit production systemd units**: Always update `oahcom/vm43-ops` and apply via `apply.sh`.
3. **Never run global `gh auth switch` on `vm-43-ubuntu`**: Multiple services share the default `gh` auth context; when elevated permissions are needed, inject `GH_TOKEN` only within a single command subshell.

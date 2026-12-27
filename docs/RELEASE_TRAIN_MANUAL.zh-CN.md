# 发布列车使用、运维与排障手册（Release Train Manual）

本文档是 `oahcom/aimba-release-train` 的完整使用、架构与运维手册，覆盖：**怎么上车、六大核心功能模块与源码级机制、自助 CLI 工具链、线上怎么跑、参数怎么配、卡住怎么查日志排障、以及不能碰的踩坑红线**。

- 仓库结构与 `chatgpt_eval_dispatch.py` 接口契约：`README.md`
- 本仓开发与审查基线规范：`.ai/BASELINE_PROMPT.md`
- A–I Owner 职责分离与合并就绪审计：`docs/T8_release_train_owner_audit.zh-CN.md`
- 宿主机权限、部署与 systemd 变更：`oahcom/vm43-ops` 仓内 `docs/OPS_GUIDE.md`

---

## 一、发布列车的两种模式与纳管仓库

所有纳管仓库的配置集中在 `scripts/ci/config/repo-profiles/*.json`，目前分为两种运行模式：

| 仓库 | 运行模式 | 当前状态 | 调度方式 | 核心门禁与合入方式 |
| :--- | :--- | :--- | :--- | :--- |
| `oahcom/AiMemoryBrainArchitecture` | `daily_batch_ff`（按日批量快进） | 已启用 (`enabled: true`) | 常驻守护服务 `aimba-release-train-turbo.service` | PR 先过 `owner_gate` 进当日 `release/YYYY-MM-DD`，再按批次验签重放 + Owner A–K 审批，整批快进推进 `main` |
| `oahcom/chatgpt-session-ops` | `single_pr_squash`（单 PR 压缩合入） | 已启用 (`enabled: true`) | 定时任务 `aimba-release-train-cso.timer`（每 30 分钟整点/半点 CST） | 要求 2 轮 × 2 份有效 Gemini HMAC 审查回执 + 9 项必过 CI → 原子解锁 Squash 合入 → 重锁 `main` → 自动部署 `so-mcp`（失败触发熔断） |
| `oahcom/aimba-release-train` | `single_pr_squash` | 未自动启用 (`enabled: false`) | 人工/授权脚本触发 | `oahcom__aimba-release-train.json` 中 `require_review_evidence=false`（自动化校验仅查 `pytest` 全绿，独立审核通过属于仓库治理流程要求），调用 `release_train_single_pr._unlock_merge_and_relock` 原子解锁合入并重锁 `main` |

---

## 二、开发者 / Agent 上车操作流程

### 1. 向 `AiMemoryBrainArchitecture` 提 PR（批量发布列车）
1. **切分支基线**：必须从当日 CST 的 `release/YYYY-MM-DD` 切出分支，PR 的 `base` 也必须指向当日 `release/YYYY-MM-DD`（禁止直接指向 `main`，仅带授权热修标签的紧急修复例外）。
2. **关联 Issue**：PR 标题或正文必须写明关联 Issue（如 `Fixes #1234`），不要在引用里把 PR 自己的编号当 Issue 写进去。
3. **补齐双审证据**：完成独立盲审后，用本仓自带的统一发布脚本写入 `AIMBA_REVIEW_EVIDENCE`（禁止手拼伪造）：
   ```bash
   python3 scripts/ci/publish_review_evidence.py --help
   ```
4. **上车前可选本地预检**：使用与线上列车同源的预检工具提前跑提示词与回执自查：
   ```bash
   python3 scripts/ci/pr_preflight_cli.py --help
   ```
5. **进入自动化流水线**：CI 跑绿并贴上 `ready-for-release` 后，`owner_gate` 会自动验收并 Squash 合入当日 `release/YYYY-MM-DD`；随后 `turbo` 列车会把已验签的提交打包重放、送 Owner 终审并快进推到 `main`。

### 2. 向 `chatgpt-session-ops` 提 PR（单 PR 列车）
1. PR 直接指向 `main`，确保 `max_diff_bytes <= 28672`（28 KiB）且 9 项必需 CI 全部通过。
2. 完成 2 轮 × 每轮 2 份带有效 HMAC 签名的 Gemini 审查回执（校验密钥位于 `/etc/aimba/gemini-receipt-hmac.key`）。
3. 等待每 30 分钟一次的 `aimba-release-train-cso.timer` 自动合入并触发 `so-mcp` 部署；若部署失败会写入熔断文件 `/var/lib/aimba-release-train/circuit-open-oahcom_2fchatgpt-session-ops.json`，排障恢复前不会继续合入后续 PR。

---

## 三、核心功能模块与源码级架构说明

以下 6 大模块对应本仓 `scripts/ci/` 全部生产核心链路，所有路径、函数名、环境变量与协议均与当前源码一致。

### 3.1 PR 准入与自动合入引擎（Owner Gate）
- **核心模块**：`scripts/ci/pr_owner_gate.py`、`scripts/ci/owner_gate_http_trigger.py`、`scripts/ci/owner_gate_state.py`、`scripts/ci/owner_gate_receipt_sig.py`、`scripts/ci/_owner_gate_receipt_reuse.py`、`scripts/ci/owner_scope_roster.py`、`scripts/ci/owner_rejection.py`、`scripts/ci/_release_train_auto_merge.py`、`scripts/ci/config/release-owners.json`。
- **双触发机制（定时轮询 + OIDC 实时 HTTP 触发）**：
  - **定时轮询**：由 `pr_owner_gate.scan_release_prs_for_owner_gate` 周期扫描目标发布分支上符合条件的 PR（受 `AIMBA_OWNER_GATE_POLLING_ENABLED`、`AIMBA_OWNER_GATE_MAX_PRS_PER_CYCLE` 与 `AIMBA_OWNER_GATE_TIME_BUDGET_SECONDS` 控制）。
  - **GitHub Actions OIDC 实时触发**：由 `owner_gate_http_trigger.OwnerGateHttpTriggerServer` 嵌入式监听回环地址 `127.0.0.1:8794`（可由 `AIMBA_OWNER_GATE_HTTP_HOST` / `AIMBA_OWNER_GATE_HTTP_PORT` / `AIMBA_OWNER_GATE_HTTP_TRIGGER_ENABLED` 控制），暴露 `POST /v1/owner-gate/trigger` 与 `GET /healthz`。`verify_oidc_token` 严格校验 RS256 签名、固定 Issuer `https://token.actions.githubusercontent.com`、固定 JWKS 地址 `https://token.actions.githubusercontent.com/.well-known/jwks`（`AIMBA_OWNER_GATE_OIDC_JWKS_URL` 禁止漂移）、`AIMBA_OWNER_GATE_OIDC_AUDIENCE`、`AIMBA_OWNER_GATE_OIDC_ALLOWED_OWNER` / `AIMBA_OWNER_GATE_OIDC_ALLOWED_REPO` 与 `AIMBA_OWNER_GATE_OIDC_WORKFLOW_PATH`，并经 `dispatch_single_pr_owner_gate` 异步派发单 PR 审核。
- **A–K 11 位 Owner 按文件路径动态路由**：
  - `owner_scope_roster.py` 读取 `scripts/ci/config/release-owners.json`（`schema_version: 2`，`chief_owner: "A"`），通过 `resolve_impacted_owners` 与 `map_changed_paths_to_owners` 根据变更文件动态计算受影响主理人：
    - **A–J 域主理人**：按 `path_prefixes` 与 `root_files` 精确匹配；其中 Owner `I`（安全与治理）额外配置 `bilateral_path_keywords`（`forget`、`fence`、`authorization`、`security`、`retention`、`legal_hold`），命中路径关键词即双向触发安全复核。
    - **K 横向主理人**：`cross_cutting: true` 且 `blocks_on_style_nits: false`，凡改动命中 `trigger_extensions`（`.rs`、`.py`、`.sh`、`.yml`、`.yaml`、`.toml`、`.json`、`.ts`、`.js`、`.go`）即触发反过度设计审查。
    - **孤儿路径兜底与两阶段终审**：未映射路径默认安全兜底给 Chief Owner `A`；Stage 1 各受影响主理人并行独立审阅后，由 Owner `A` 执行 Stage 2 终审。
- **Ed25519 签名回执与 Dual-DB 跨轮复用**：
  - `owner_gate_receipt_sig.py` 使用域分离前缀 `aimba-owner-gate-receipt-v1` 对 Owner Gate 回执执行 Ed25519 签名与校验（`sign_owner_gate_receipt`、`verify_owner_gate_receipt_signature`），由 `AIMBA_OWNER_GATE_SIGNING_KEY_PATH`、`AIMBA_OWNER_GATE_SIGNING_PUBKEY`、`AIMBA_OWNER_GATE_REQUIRE_SIGNING` 控制。
  - `_owner_gate_receipt_reuse.py` 以只读方式扫描 Gemini 回执表与 ChatGPT `chatgpt_jobs` 双库（`find_reusable_owner_approval_in_receipts`、`find_per_pr_owner_scope_approval_in_receipts`），在默认 `DEFAULT_DOMAIN_SCOPE_MAX_AGE_SECONDS`（`86400.0` 秒）窗口内复用同提示词或同域指纹的有效批准；若存在未解除的较新拒绝记录则自动阻断复用。
- **自动 Squash 合入、打回与防重复派发**：
  - 审核通过后由 `_release_train_auto_merge.maybe_auto_squash_merge` / `apply_auto_squash_merge_for_action`（受 `AIMBA_OWNER_GATE_AUTO_SQUASH_MERGE` 控制，默认开启）实时复核 PR 状态与评论证据，并通过 `<lock_file>.ref-update.lock` 窄跨进程互斥锁与 Phase 2 分支推进互斥（锁被 Phase 2 占用时非阻塞跳过并记录 `skip_reason=ref_update_lock_busy`，下拍重试），使用 `--squash --match-head-commit <head_sha>` 锁定头部并完整保留 `%B` 提交说明合入当日 `release/YYYY-MM-DD`。
  - **长周期 `owner-gate-bg` 保活反饥饿（Issue #487）**：当主周期 `release_train.py` 进入长耗时扫描/终审/二分阶段时，`_release_train_turbo_lifecycle.run_owner_gate_bg_loop` 在后台线程按 `AIMBA_OWNER_GATE_BG_INTERVAL_SECONDS`（默认 `90.0s`，通过无锁非阻塞 `os.pipe()` 自管道 + `selectors` 立即响应停止/交接信号，并支持 `cycle_gen` 跨周期原子接力）周期性执行单飞不重入的 `owner_gate` 巡检（受 `AIMBA_OWNER_GATE_BG_LOOP_ENABLED` 与 `AIMBA_OWNER_GATE_BG_MAX_RUNS_PER_CYCLE` 控制），每拍输出 `[turbo] event=owner_gate_bg_tick` 结构化日志，避免已就绪 PR 在长周期内被饿死；当 `main_sync` 处于非冲突 CI 等待态（`main_sync_wait_mode=waiting`）时允许只读巡检（`auto_squash_merge=False`），真冲突时仍保持 Fail-Closed 不合入。
  - **陈旧失败 `pr-gate.yml` 幂等自动重跑（Issue #487）**：当 Owner 回执或经 `verify_review_evidence` 校验通过的 2/2 Review Evidence 评论（无可用 `session_verifier` 时 Fail-Closed 拒绝推进锚点）晚于失败的 `pr-gate.yml` 运行时间（`evidence_anchor_ts = max(receipt.created_at, latest_valid_review_evidence_created_at)`）时，`_release_train_auto_merge_helpers.run_stale_pr_gate_rerun` 会幂等触发 `gh run rerun <run_id> --failed` 并在 `pr_owner_gate_attempts.json` 中按 `(repo, pr_number, head_sha, workflow_run_id)` 持久化计数与 UTC 锚点时间戳，同时按 `updated_at` 有界裁剪（保留近 30 天、上限 500 条；受 `AIMBA_OWNER_GATE_STALE_RERUN_ENABLED` 与 `AIMBA_OWNER_GATE_STALE_RERUN_MAX_PER_HEAD` 控制；瞬态 API 错误不消耗配额，伪造评论不推进锚点）。
  - 打回时由 `owner_rejection.py`（`parse_rejection_scope`、`isolate_and_replay_remaining_prs`、`notify_rejected_integrated_prs`，默认 `DEFAULT_MAX_OWNER_REJECT_ROUNDS = 3`）解析被拒 PR 范围、隔离并重放剩余提交、向原 PR 写可追溯退回评论。
  - `owner_gate_state.py` 通过 `pr_owner_gate_attempts.json` 与文件锁（`try_reserve_attempt_with_lock`、`mark_attempt_outcome_with_lock`、`release_reserved_attempt_on_transient_error_with_lock`）实现按 `(PR, head_sha)` 尝试去重与并发限流（`AIMBA_OWNER_GATE_MAX_CONCURRENT_PRS`、`AIMBA_OWNER_GATE_MAX_IN_FLIGHT_DISPATCHES`、`AIMBA_OWNER_GATE_STALE_ATTEMPT_TTL_SECONDS`），防止同一提交重复派发；瞬态失败会释放占位，支持人工评论或重试标签重新触发。

### 3.2 每日发布分支生命周期与看门狗
- **核心模块**：`scripts/ci/release_train_main_sync.py`、`scripts/ci/release_train_turbo.py`、`scripts/ci/_release_train_turbo_lifecycle.py`、`scripts/ci/_release_train_turbo_helpers.py`、`scripts/ci/_release_train_integration_sync.py`、`scripts/ci/release_train_locking.py`、`scripts/ci/release_train_github.py`。
- **`main` 反向同步（`main_sync`）**：
  - `release_train_main_sync.sync_main_to_active_release` 检测 `main` 是否有尚未回流到当日 `release/YYYY-MM-DD` 的提交，通过 `sync/main-to-release-YYYY-MM-DD` 分支与 `sync-main-to-release` 标签创建或复用可信反向同步 PR（`is_trusted_sync_pr_for_main` 校验提交作者可信性）。遇到合并冲突时可调用 `default_ai_conflict_resolver` 生成受路径白名单校验的解冲突提交；冲突无法自动消解则上报 `blocker_kind=main_sync_blocked`。
  - **零改动回流 PR 合规件自动补齐与 Phase 0 严格白名单跳过（Issue #485）**：当仓库 Profile（如 `scripts/ci/config/repo-profiles/oahcom__AiMemoryBrainArchitecture.json`）启用 `sync_pr_compliance` 且未关闭 `AIMBA_SYNC_PR_COMPLIANCE` 时，列车创建回流 PR 自动附加合规标签（如 `no-issue-required`）与通用必备正文行（`Related issue(s): NONE`，且禁止裸 `#NNN` 引用）；遇到 0-diff 同步提交时，从 `scripts/ci/config/templates/`（带 `os.lstat` / `resolve().relative_to()` 路径与符号链接防逃逸校验）自动渲染 3 份纯 LF 三语同步审计文档合入单父回流提交，并仅在存在合规审计文件时追加双语清单正文（`BILINGUAL-MANIFEST: COMPLETE`、`- Semantic parity reviewed by: Architecture Governance`、`- Pairs covered: ...`；非零热修回流 PR 不输出双语清单块）。对已开放回流 PR 先判全绿合入，仅对未全绿且缺合规件或为 0-diff 的 PR 在 `AIMBA_SYNC_PR_COMPLIANCE_MAX_REPAIR_ATTEMPTS` 上限内幂等补齐（`main_sync` 日志透出 `detail=compliance_applied` / `compliance_metadata_repaired` / `compliance_commit_repaired` / `compliance_repair_cap_reached`，且 `needs_commit` 在 `git push` 成功后才扣减自愈额度）。回流 PR 合入 `release/*` 后，`scripts/ci/release_train_integration.py` 与 `scripts/ci/release_train_selection.py` 在 Phase 0 仅对“已启用 `sync_pr_compliance` + 单父 + 唯一合法 `Synced-Main-SHA`（`main_sha` 祖先）+ GitHub REST 作者/提交者可信 + 全部变更路径严格命中白名单审计模式”的提交标记 `trusted_main_sync_commit:structural_skip`，夹带任意额外文件立即 Fail-Closed 走正常验签。
- **跨 CST 零点自动改基（`rollover_retarget`）**：
  - `_release_train_turbo_lifecycle.current_cst_date` 按中国标准时间（CST）确定当日分支；跨零点切换新一天 `release/YYYY-MM-DD` 后，即使 `main_sync` 处于回流 PR 等待态（`main_sync_wait_mode=waiting`），`_release_train_turbo_helpers.run_pre_cycle_governance_hooks` 仍会触发 `_release_train_integration_sync.retarget_rollover_open_prs`（仅在 `main_sync` 永久阻断时跳过，且不提前放行 `owner_gate`）。
  - 扫描逻辑通过 `discover_older_release_bases_with_prs`（基于 `list_open_prs_for_diagnostics`）**按需筛选真正存在开放 PR 的旧日期 `release/*` 分支**，不再全量扫描无开放 PR 的历史分支；若无在途 PR 则快速返回 `status=no_open_prs checked_bases=0`。仅当旧分支相对今日分支满足 `ahead_by == 0` 且 `compare_status in {"identical", "behind"}` 时执行改基；否则 Fail-Closed 拒改并打印含 `open_pr_numbers` 的 `rollover_retarget_refused` 告警事件。
  - 受 `AIMBA_ROLLOVER_RETARGET_ENABLED`（默认 `1`，设为 `0` 跳过并记录 `status=disabled_by_env`）、`AIMBA_ROLLOVER_RETARGET_MAX_PRS`（默认 `20`，合法范围 `[1, 100]`，超限留待下轮并记录 `truncated_count`）与 `AIMBA_ROLLOVER_RETARGET_COMMENT_ENABLED`（默认 `1`）控制；启用评论时会在改基成功的 PR 上写入带幂等标记 `<!-- aimba-rollover-retarget: old_base=<old> new_base=<new> -->` 的审计评论（评论失败仅告警记录 `comment_failed`，不影响改基成功状态），改基后原有 `head_sha`、Owner Gate 回执与 `AIMBA_REVIEW_EVIDENCE` 均保持有效、无需重审。
- **发布分支保护对齐与 `main` 锁保护看门狗**：
  - `_release_train_turbo_helpers.run_pre_cycle_governance_hooks` 在每轮周期前根据 Profile 的 `reconcile_daily_release_branches` 自动对齐当日 `release/*` 分支保护规则并打印 `release_protection_reconciled` 事件。
  - `release_train.ensure_branch_locks` → `release_train_locking._ensure_branch_locks_impl` 联合 `release_train_github.GitHubCLI.get_branch_protection` 检查 `repo-profiles/*.json` 中的 `watchdog_enabled` 与 `lock_main`：若 `watchdog_enabled` 为 `false` 则 Fail-Closed 拒绝执行；启用时自动确保 `main` 处于锁定与受保护状态，并受 `recover_phase2_checkpoint` 约束，避免在合法 Phase 2 事务窗口内误锁。

### 3.3 批量晋升与冲突自愈全流水线（Phase 0 → Staging 重放 → 终审 → 二分隔离 → Phase 2 快进）
- **核心模块**：`scripts/ci/release_train.py`、`scripts/ci/release_train_stages.py`、`scripts/ci/release_train_selection.py`、`scripts/ci/release_train_selection_replay.py`、`scripts/ci/_release_train_batch_floor.py`、`scripts/ci/_release_train_attested_replay.py`、`scripts/ci/_release_train_integration_sync.py`、`scripts/ci/_release_train_combine_commit.py`、`scripts/ci/_release_train_conflict_reconciliation.py`、`scripts/ci/_release_train_issue_bundle.py`、`scripts/ci/release_train_issue_binding.py`、`scripts/ci/_release_train_integrated_conflict_guard.py`、`scripts/ci/release_train_convergence.py`、`scripts/ci/release_train_convergence_runner.py`、`scripts/ci/release_train_promotion_isolation.py`、`scripts/ci/release_train_promotion_split.py`、`scripts/ci/release_train_phase2.py`、`scripts/ci/release_train_issue_close.py`、`scripts/ci/release_train_issue_bounce_back.py`。
- **端到端数据流**：
  1. **Phase 0 预检与未验签隔离**：`release_train.run_release_train` 经 `release_train_stages.stage_preflight_and_branch` 与 `prepare_staging_workspace` 建好隔离 staging 工作区；`release_train_selection.audit_and_replay_integration_branch` 联合 `release_train_selection_replay._audit_with_isolation_slot_budget` 审计当日 `release/*` 相对 `main` 的提交。开启 `AIMBA_ISOLATE_UNVERIFIED_INTEGRATED=1` 时，未通过验签的已合入提交会被隔离跳过而不阻塞后续有效提交。
  2. **Issue / 原子组绑定与物理硬上限**：`release_train_issue_binding.extract_linked_issue_numbers` 从 PR 元数据、标题与正文提取关联 Issue（排除 PR 自引用），`_release_train_issue_bundle.build_unified_atomic_units` 将同 Issue 提交及“老提交 + 补验签补丁”归并为原子组；`_release_train_attested_replay.prepare_staging_attested_batch` 按有效 Issue/原子组名额截断批次，并用 `AIMBA_HARD_MAX_COMMITS_PER_BATCH` 兜底物理提交条数上限。
  3. **凑批门槛、尾批排空与 Plan Z 统一流式补位波次引擎**：
     - `_release_train_batch_floor.py`（`count_net_effective_issues`、`bill_unit_issue_quota`、`resolve_min_commits`、`resolve_tail_drain_seconds`、`_check_bypass`）依据 `AIMBA_MIN_ISSUES_PER_BATCH` 与 `AIMBA_BATCH_TAIL_DRAIN_SECONDS` 判断是否达到发车门槛；未达门槛且未满足旁路条件（未到尾流静默窗口、无已合入提交级阻塞或仍存在截断未扫提交）时输出 `batch_floor_decision` 并返回 `batch_underfilled_waiting`；未合入 `release/*` 的开放 PR 不再影响发车阈值与放行。
     - 首轮重放若因冲突或已在 `main` 落地产生空缺，Plan Z 统一流式补位波次引擎 `_release_train_integration_sync._stream_top_up_waves` 会依次消费 `carry_over` 与剩余 `pending` 候选直至填满配额或耗尽队列，并由共享重放通道 `_release_train_combine_commit._run_replay_pass`（经 `release_train_git_utils._run_replay_pass` 统一承接 Pass 1 与收敛隔离 Pass 2）保持 `Aimba-Combine-With-Commit` 归并/折叠语义一致；增量收敛冲突按 `_release_train_conflict_reconciliation.partition_convergence_conflicts` 做合并原子组闭包切分（Fail-Closed）。
     - 当批次前缀存在非连续截断时，`_resolve_partial_batch_convergence_ref` 自动执行反向合并预检（退回整条 `release/*` 分支检查作为 Fail-Closed 安全底线）。
  4. **冲突升级计数器与 AI 自动解冲突收敛**：
     - 同一已合入提交反复重放冲突时，`_release_train_integrated_conflict_guard.invoke_eject_replay_failures` 在 `integrated_conflict_replay_state.json` 中累计冲突指纹计数；达到 `AIMBA_INTEGRATED_CONFLICT_ESCALATION_THRESHOLD`（默认 `2`，合法范围 `[1, 20]`）即触发升级处置。
     - `release_train_convergence.py`（`find_blocking_ancestors`、`check_convergence_guardrails`）识别阻塞祖先并校验收敛护栏；`release_train_convergence_runner.py`（`execute_convergence_action`、`run_transient_convergence_hook`）在独立临时 worktree 中调用 `AIMBA_CONVERGENCE_AI_CMD` 自动生成收敛补丁并验签，不污染主工作目录。
  5. **Owner 终审与二分隔离（Bisect Isolation）**：
     - `release_train_promotion_split.promote_decoupled_batch` 与 `release_train_promotion_isolation.py`（`SubsetProbeCache`、`run_bisect_probe`、`_run_chunk_bisect_and_verify`、`_run_owner_approval_isolation_loop`）负责解耦晋升：一旦某分块 CI 失败或 Owner 终审打回，列车按原子组粒度自动执行二分探测，精准剔除坏提交/被拒原子组并保留其余健康提交继续推进，避免单颗坏提交引发队头阻塞（HOL blocking）；若命中 CI 队列超时（`CIQueueTimeoutError`）则禁止误拆分健康批次。
  6. **Phase 2 原子快进与关联 Issue 自动收口 / 打回**：
     - 终审通过后，`release_train_stages.stage_promotion_and_rotation` → `release_train_locking.execute_phase2_promotion_with_toctou` → `release_train_phase2.run_phase2_promotion` 按事务检查点执行“解锁 `main` → 原子快进推送 `main` → 立即重锁 `main` → 反向同步当日发布分支”。
     - 推进成功后，`release_train_issue_close._close_linked_issues_after_main_push` 幂等关闭本次晋升 PR 关联的开放 Issue；若 PR 在重放或隔离阶段被踢出，则由 `release_train_issue_bounce_back.bounce_back_linked_issues` 幂等重开并贴标评论通知关联 Issue。

### 3.4 单 PR 压缩合入模式（`single_pr_squash`）、部署熔断与紧急热修通道
- **核心模块**：`scripts/ci/release_train_single_pr.py`、`scripts/ci/config/repo-profiles/*.json`。
- **体积上限与敏感文件保护**：
  - `run_single_pr_squash` 按对应仓库 Profile 校验 `merge_strategy.max_diff_bytes`（`oahcom__chatgpt-session-ops.json` 与 `oahcom__aimba-release-train.json` 均为 `28672` 字节，超限即拒绝并返回 `diff_too_large`）。
  - 针对 `post_merge_deploy.deploy_unit_globs`（如 `deploy/**/*.service`、`deploy/**/*.timer`、`deploy/**/*.socket`、`deploy/**/*.conf`）和 `lockfile_globs`（如 `**/Cargo.lock`、`**/package-lock.json`、`**/poetry.lock`、`**/uv.lock`、`**/yarn.lock`、`**/pnpm-lock.yaml`），PR 变更一旦命中即拦截，防止未经人工复核的部署单元或依赖锁文件自动上线。
- **2×2 Gemini HMAC 审查回执校验**：
  - 当 Profile 启用 `require_review_evidence: true`（如 `oahcom/chatgpt-session-ops`）时，`_verify_receipts` 强制校验 `clean_review_rounds: 2` × `reviews_per_round: 2` 份由 `/etc/aimba/gemini-receipt-hmac.key` 签名的有效回执，以及 Profile 声明的全部 9 项必需 CI 检查。
- **原子合入、自动部署与失败熔断**：
  - 通过全部门禁后，`_unlock_merge_and_relock` 原子完成“解锁 `main` → Squash 合入 → 立即重锁 `main`”。
  - 若 Profile 配置了 `deploy_service`（如 `so-mcp`），`_run_deploy` 调用 `sudo -n /usr/local/sbin/svc-deploy so-mcp` 执行上线部署；一旦部署失败，`_safe_write_cb` 原子写入熔断文件（`circuit-open-oahcom_2fchatgpt-session-ops.json`，并拒绝 symlink 路径防篡改），后续定时轮询检测到该文件存在会直接返回 `blocker_kind: "circuit_open"` 停发。
- **`priority:p0-hotfix` 紧急热修插队规则**：
  - 当 Profile 的 `hotfix_priority.enabled` 为 `true` 时，列车通过 `owner_gate_state.verify_trusted_p0_hotfix_actor` 核验 `priority:p0-hotfix` 标签必须由 `trusted_logins`（如 `oahcom`、`oahcom0831-design`）账号添加，核验通过后由 `release_train_selection.sort_prs_with_p0_hotfix` 将热修 PR 置顶优先处理，防止不可信账号滥用插队。

### 3.5 高可用、安全门禁与崩溃恢复底座
- **核心模块**：`scripts/ci/release_train_receipt_ledger.py`、`scripts/ci/release_train_evidence.py`、`scripts/ci/_release_train_gemini_somcp.py`、`scripts/ci/chatgpt_eval_dispatch.py`、`scripts/ci/release_train_drift_gate.py`、`scripts/ci/release_train_eleven_questions.py`、`scripts/ci/release_train_prompt_budget.py`、`scripts/ci/release_train_locking.py`、`scripts/ci/release_train_signal_guard.py`、`scripts/ci/_release_train_turbo_runtime.py`、`scripts/ci/_release_train_turbo_helpers.py`、`scripts/ci/_release_train_promotion_split_helpers.py`。
- **Gemini Bridge 双实例高可用、ChatGPT 回退与不可变 SQLite 回执账本**：
  - `release_train_receipt_ledger.py` 默认接入本地双实例 Gemini Bridge（`DEFAULT_GEMINI_BRIDGE_URLS = "http://127.0.0.1:3394,http://127.0.0.1:3393"`），并将验签回执持久化至不可变 SQLite 账本 `receipts.sqlite3`（验签读取经 `open_readonly_sqlite` 加装只读 SQLite authorizer，防止校验期误写）；`_release_train_gemini_somcp.py`（`extract_gemini_reviewer_receipt_from_somcp`、`verify_somcp_turn_provenance`）负责校验 `so-mcp` 会话溯源与归档信封。
  - `chatgpt_eval_dispatch.py` 在 `AIMBA_EVAL_PROVIDER=gemini_with_chatgpt_fallback` 下优先走 `_try_gemini_primary`，命中可降级故障时自动切换 `_dispatch_with_retry` 回退至 `so-mcp` ChatGPT 队列，同时强制校验基线摘要文件（`AIMBA_BASELINE_DIGEST_PATH`）与 `AIMBA_EXPECTED_MAIN_SHA`。
- **`AIMBA_REVIEW_EVIDENCE` 验签机制**：
  - `release_train_evidence.py`（`verify_review_evidence`、`validate_schema_version_and_v2_fields`）按 `AIMBA_EVIDENCE_SCHEMA_V2_CUTOFF`（默认 `2026-12-10T06:00:00Z`）强制切换 V2 11 字段 Schema（禁止越过截止时间降级为 V1），并绑定 `head_sha`、独立 `worker`/`reviewer_1`/`reviewer_2` 会话隔离与 SQLite 溯源校验。
- **域级漂移裁剪、11 问对抗审计与提示词预算护栏**：
  - `release_train_drift_gate.py`（`scope_owner_review_context`、`filter_diff_summary_for_domain`）按 Owner 职责路径过滤 Diff 摘要，降低无关文件噪声。
  - `release_train_eleven_questions.py`（`AIMBA_ELEVEN_QUESTIONS_AUDIT`、`validate_eleven_questions_reply`）强制要求 Owner 回复在最终审批块之前逐条给出 `Q1:` 至 `Q11:` 的实质性回答，漏答或模板敷衍直接 Fail-Closed 拒收。
  - `release_train_prompt_budget.py`（`enforce_owner_prompt_byte_budget`）强制将 Owner 提示词控制在 `PROMPT_HARD_BYTE_LIMIT = 28_000` 字节以内（严格 `<= 27_999` UTF-8 字节），优先裁剪超长 Diff 并写入截断提示，同时硬保护 `Fail-Closed Hard Floor` 与审批输出协议不被截断。
- **停滞熔断、WAL 崩溃恢复、优雅退出与健康探针**：
  - **停滞熔断（`STALL_CIRCUIT_OPEN`）**：`_release_train_turbo_helpers.compute_stall_fingerprint` 对阻塞原因归一化计算拓扑指纹，连续命中 `AIMBA_STALL_BREAKER_THRESHOLD`（默认 `2` 次；`ci_timeout`、`rate_limit`、`lock_contention` 豁免，`batch_underfilled_waiting` 使用独立上界阈值）后由 `release_train_turbo.py` 打印 `ALERT [STALL_CIRCUIT_OPEN]`。
  - **WAL 崩溃恢复与启动 GC**：`release_train_locking.recover_phase2_checkpoint` 负责在异常重启后幂等恢复未完成的 Phase 2 事务检查点；`_release_train_promotion_split_helpers.CleanupWAL` 记录临时目录与远程 staging 分支墓碑，守护进程拿锁启动时自动执行残留回收并打印 `startup_gc_done`。
  - **SIGTERM 优雅退出清理预算**：`release_train_signal_guard.ShutdownSignalGuard`（默认 `cleanup_budget_seconds = 24.0`、`child_terminate_grace_seconds = 3.0`）追踪所有子进程组，收到 `SIGTERM`/`SIGINT` 时先优雅终止子进程树再在预算内清理本地临时目录与远程 staging 分支；外层 `turbo` 由 `_release_train_turbo_runtime.py` 的 `AIMBA_TURBO_STOP_GRACE_SECONDS`（默认 `30.0`）与 `AIMBA_TURBO_SUBPROCESS_GRACE_SECONDS`（默认 `1.0`）协调收尾。
  - **结构化健康探针（`[aimba-health-v1]`）**：`_release_train_turbo_helpers.emit_aimba_health_v1` 与 `release_train_single_pr._emit_health_v1_cycle_ok` 向标准输出打印统一 `[aimba-health-v1]` JSON 行（状态枚举为 `ready`、`cycle_ok`、`fatal`），供宿主机探针与告警链路消费。

### 3.6 开发者自助 CLI 工具链（实测可执行命令）
所有命令均在仓库根目录（或快照目录）下执行，参数均经 `--help` 实测核验：

1. **`scripts/ci/publish_review_evidence.py` — 发布标准 11 字段双审证据**
   - **适用时机**：发审前做零副作用预检（`prompt-check`），以及独立双审（`Builder != R1 != R2`）完成后自动落库/验签回执、转义 `-->` 渲染 Schema V2 证据并可选发布（`submit`，默认 dry-run，显式 `--apply` 才写远端/SQLite，禁止手拼评论）；同时完全向后兼容旧版无子命令调用方式。
   - **核心子命令与参数**：
     - `prompt-check`：`--repo`、`--pr`（必填）；可选 `--head-sha`、`--pr-body-file`、`--prompt-file`（可重复）、`--repo-dir`、`--commit-message-file`、`--worker-session`、`--reviewer-1`、`--reviewer-2`、`--review-provider`、`--reviewer-1-provider`、`--reviewer-2-provider`、`--json`。零副作用校验 `worker_session` 规范前缀、`Aimba-Combine-With-Commit`/`Aimba-Attests-Commit` 一致性、PR 正文静态风险（如花括号路径展开与未闭合 HTML 注释）与目标仓预检。
     - `submit`：`--repo`、`--pr`、`--worker-session`、`--reviewer-1`、`--reviewer-2`、`--reviewer-1-account`、`--reviewer-2-account`（必填）；可选 `--head-sha`、`--repo-dir`、`--reviewer-1-prompt-file`、`--reviewer-1-reply-file`、`--reviewer-2-prompt-file`、`--reviewer-2-reply-file`、`--review-provider`、`--reviewer-1-provider`、`--reviewer-2-provider`、`--pr-body-file`、`--commit-message-file`、`--combine-with-commit`、`--integration-commit-sha`、`--session-db`、`--apply`、`--add-ready-label`、`--skip-record-receipt`、`--force-repost`、`--json`。默认 dry-run 零副作用；加 `--apply` 后自动调用 `svc-gemini-receipts` 写/验回执、本地 `verify_review_evidence` 自检、按同 `head_sha` 幂等发评并支持半成功贴标续跑。
     - 旧版无子命令模式：`--repo`、`--pr`、`--worker-session`、`--reviewer-1`、`--reviewer-2`（必填）；可选 `--head-sha`、`--review-provider`、`--reviewer-1-provider`、`--reviewer-2-provider`、`--session-db`、`--supersedes-commit`、`--combine-with-commit`、`--integration-commit-sha`、`--dry-run`、`--json`。
   - **常用示例（可直接复制执行：先 `prompt-check` 预检，再 `submit` 默认 dry-run 校验，确认无误后追加 `--apply --add-ready-label`）**：
     ```bash
     # 步骤 1：发审前零副作用预检（检查 PR 正文、trailer、worker 命名与 prompt 绑定）
     python3 scripts/ci/publish_review_evidence.py prompt-check \
       --repo oahcom/AiMemoryBrainArchitecture \
       --pr 4860 \
       --worker-session "gemini-worker-4860" \
       --json

     # 步骤 2：双审完成后 submit（默认 dry-run 零副作用；正式落库发评请追加 --apply --add-ready-label）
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

2. **`scripts/ci/pr_preflight_cli.py` — 开发者自助 PR 预检与回执复用检查**
   - **适用时机**：提 PR 上车前，用与线上完全一致的提示词构造器和回执复用逻辑提前检查路由、孤儿路径、提示词体积及可选派发预审。
   - **核心参数**：`--pr`、`--base`、`--head`（必填）；可选 `--repo`、`--repo-root`、`--expected-main-sha`、`--title`、`--changed-file`（可重复）、`--layer {1,2,both}`、`--strict-orphans`、`--dispatch`、`--eval-cmd`、`--provider {gemini_with_chatgpt_fallback,gemini,chatgpt}`、`--session-db`、`--max-workers`、`--include-prompts`、`--stamp-release-gate`、`--attempt-state-file`、`--post-comment-cmd`。
   - **常用示例（仅本地构造路由与回执复用检查，不派发外部模型）**：
     ```bash
     python3 scripts/ci/pr_preflight_cli.py \
       --repo oahcom/AiMemoryBrainArchitecture \
       --pr 1234 \
       --base "<release_base_sha>" \
       --head "<pr_head_sha>" \
       --expected-main-sha "<main_head_sha>" \
       --layer both
     ```

3. **`scripts/ci/release_train_preflight.py` — CI 契约与静态基线自检**
   - **适用时机**：修改 `scripts/ci/` 下脚本、配置 Profile 或必需检查清单后，在提 PR / 合并前做快速静态契约校验。
   - **核心参数**：`--ci-contract-check`（必选）、`--repo-root`（可选）。
   - **常用示例**：
     ```bash
     python3 scripts/ci/release_train_preflight.py --ci-contract-check
     ```

---

## 四、线上日常运维与常用排查命令（`vm-43-ubuntu`）

### 1. 关键目录与状态文件
- **拉取与快照执行入口**：`/opt/aimba-release-train/run_from_main.sh`（启动时从 `oahcom/aimba-release-train` 的 `main` 稀疏拉取 `scripts/ci`、`scripts/ops`、`prompts`、`14-ai-development/prompts` 到缓存目录 `/var/lib/aimba-release-train/main-scripts`，再物化为不可变快照 `/var/lib/aimba-release-train/main-scripts-snapshots/<HEAD_SHA>` 并从该快照执行，避免运行中途被并发同步覆盖）。
- **宿主机登录 MOTD 入口**：本手册入口已集成到 `vm43` 登录提示 `/etc/update-motd.d/99-ops-guide`（由 `oahcom/vm43-ops` 的 `motd/99-ops-guide` 与 `docs/OPS_GUIDE.md` 纳管，经 `/opt/prod-repos/vm43-ops/apply.sh` 下发），所有登录 `vm43` 的用户均可在登录欢迎语中直接看到本地路径与 GitHub 链接。
- **状态目录 `/var/lib/aimba-release-train/`**：
  - `status.json` 与 `status-oahcom__*.json`：`status.json` 是 `release_train_status.py` 的默认状态文件，供 AMBA `aimba-release-train-turbo.service`（未显式传 `--status-file`）记录最近一次周期摘要；`status-oahcom__<repo>.json` 是 `scripts/ci/config/repo-profiles/*.json` 中 `state_isolation.status_file` 声明的按仓隔离状态路径（用于多仓/单 PR 列车隔离运行态）。
  - `release-train.lock` / `release-train-oahcom__chatgpt-session-ops.lock`：仓库级防并发锁文件。
  - `integrated_conflict_replay_state.json`：已合入提交的冲突重放与升级状态。
  - `pr_owner_gate_attempts.json`：`owner_gate` 对各 PR 的尝试与去重记录。
  - `circuit-open-oahcom_2fchatgpt-session-ops.json`：`cso` 部署失败后的熔断锁文件。
  - `mirror.git`：本地裸镜像，加速批次重放与拓扑检查。

### 2. 日常必用命令（免 sudo）
```bash
# 1. 看两大列车服务运行状态
systemctl is-active aimba-release-train-turbo.service aimba-release-train-cso.timer

# 2. 看 turbo 列车最近 50 行实时日志（确认 scripts_sha 是否已是最新 main）
journalctl -u aimba-release-train-turbo.service -n 50 --no-pager

# 3. 过滤近 2 小时关键事件（批次摘要、卡死原因、owner_gate、熔断告警）
journalctl -u aimba-release-train-turbo.service --since "2 hours ago" --no-pager \
  | grep -E "cycle_start|cycle_end|staging_batch_summary|batch_floor_decision|owner_gate|main_sync|STALL_CIRCUIT_OPEN"

# 4. 看 chatgpt-session-ops 单 PR 列车最近一次执行日志
journalctl -u aimba-release-train-cso.service -n 50 --no-pager
```

> **版本生效提醒**：`aimba-release-train-turbo.service` 是 `Type=simple` 常驻进程，内部跑 `run_forever()` 循环。往 `oahcom/aimba-release-train` 的 `main` 合入新修复后，若日志里的 `scripts_sha=` 仍停在旧 SHA，须执行白名单入口 `sudo /usr/local/sbin/svc-deploy aimba-release-train-turbo`：该入口以 `restart_snapshot` 模式持有 `/run/lock/aimba-release-train-mode.lock`、校验冲突定时单元（`aimba-release-train.timer` / `aimba-release-train.service`）处于 `inactive`/`failed` 且 `turbo` 处于 `active`/`activating`/`failed`、解析目标 `origin/main` SHA 后重启服务触发 `run_from_main.sh` 拉取并物化新快照，随后执行 `30s` 新 `MainPID` 稳定性观察及 `aimba_turbo_deploy_gate.py` 卫生与 `expected_scripts_sha` 遥测校验（不支持 `rollback-1`/`rollback-2`，回滚须在 GitHub `main` revert 后重新执行）。**严禁直接手改 `/etc/systemd/system/`**，所有服务配置变更必须先改 `oahcom/vm43-ops` 仓库再执行 `/opt/prod-repos/vm43-ops/apply.sh`。

---

## 五、核心环境变量与实际影响

以下为线上 `aimba-release-train-turbo.service` 和核心模块最常调的参数：

| 环境变量 | 当前线上/默认值 | 实际作用与调整影响 |
| :--- | :--- | :--- |
| `AIMBA_MAX_COMMITS_PER_BATCH` | 线上 `50` | 单批最多装入多少个**不同有效 Issue / 原子组**（名字历史沿用 `COMMITS`，实际已按 Issue/原子组口径计费，兼容 `AIMBA_MAX_ISSUES_PER_BATCH`）。调大吞吐更高，但单批冲突面和审批成本变大。 |
| `AIMBA_HARD_MAX_COMMITS_PER_BATCH` | 默认公式 `max(effective_max * 4, 120)`，上限 `1000`（线上 50 Issue 时为 `200`） | 物理提交条数的绝对硬上限（`_release_train_attested_replay.py`），防止某几个大 Issue 包含过多提交把单批撑爆；非法值或越界 fail-closed。 |
| `AIMBA_MIN_ISSUES_PER_BATCH` | 未配置且 `max_commits > 1` 时默认等于 `AIMBA_MAX_COMMITS_PER_BATCH`（线上即 `50`）；显式设 `0` 才关闭 | 批次最小发车门槛（`_release_train_batch_floor.py`），配合 `AIMBA_BATCH_TAIL_DRAIN_SECONDS`（默认 `300s`）使用；未凑够且未到尾流放行窗口时进入 `batch_underfilled_waiting` 等待新提交，未合入 `release/*` 的开放 PR 不再影响发车阈值与放行。 |
| `AIMBA_MAX_CAP_DEFERRED_REFILL_ROUNDS` | **已废弃/移除（Issue #477）** | Plan Z 统一流式补位引擎（`_release_train_integration_sync._stream_top_up_waves`）上线后该参数已移除且不再生效；若仍配置，启动补位时会向 stderr 打印 `WARNING: AIMBA_MAX_CAP_DEFERRED_REFILL_ROUNDS is removed (Issue #477) and ignored` 并直接忽略。 |
| `AIMBA_ISOLATE_UNVERIFIED_INTEGRATED` | 线上 `1` | 开启后遇到未通过验签的已合入提交会将其隔离跳过，不让单颗坏提交卡死整条发布分支。 |
| `AIMBA_DEFER_PHASE0_CI` | 线上 `1` | 延迟部分 Phase0 校验以加快批次筛选与重放反馈。 |
| `AIMBA_OWNER_GATE_MAX_PRS_PER_CYCLE` | 源码默认 `2`（上限 `50`），线上 systemd 配置为 `10` | 每轮 `owner_gate` 最多扫描处理的候选 PR 数量（`owner_gate_state.py`），控制 GitHub API 速率和单轮耗时。 |
| `AIMBA_OWNER_GATE_BG_LOOP_ENABLED` | 默认 `1`（`0`/`false`/`no`/`off` 关闭；非法值 Fail-Closed 关闭并输出 stderr `WARNING`） | 控制长周期期间 `owner-gate-bg` 是否周期性保活巡检（`_release_train_turbo_lifecycle.py`）；关闭后退回旧版每周期仅执行 1 次。 |
| `AIMBA_OWNER_GATE_BG_INTERVAL_SECONDS` | 默认 `90.0`（范围 `[15.0, 1800.0]`） | `owner-gate-bg` 保活线程两拍之间的无锁自管道 `selectors` 等待间隔秒数；收到停止、周期结束或跨周期接力信号时立即唤醒。 |
| `AIMBA_OWNER_GATE_BG_MAX_RUNS_PER_CYCLE` | 默认 `40`（范围 `[1, 200]`） | 单个长周期内 `owner-gate-bg` 保活巡检的最大轮次上限，防止极端长周期无限刷 API。 |
| `AIMBA_OWNER_GATE_STALE_RERUN_ENABLED` | 默认 `1`（`0`/`false`/`no`/`off` 关闭；非法值 Fail-Closed 关闭并输出 stderr `WARNING`） | 控制是否对早于最新合法回执/2/2 Review Evidence 的失败 `pr-gate.yml` 检查执行幂等自动重跑（`_release_train_auto_merge_helpers.py`）；设为 `0` 会禁用全部 `pr-gate.yml` 自动重跑。 |
| `AIMBA_OWNER_GATE_STALE_RERUN_MAX_PER_HEAD` | 默认 `2`（范围 `[1, 5]`） | 单个 `(repo, pr_number, head_sha)` 允许自动重跑陈旧失败检查的最大次数；达上限后输出 `stale_check_rerun_cap_reached` 停止重跑。 |
| `AIMBA_EVAL_PROVIDER` | 线上 `gemini_with_chatgpt_fallback` | Owner 评审执行引擎；优先走本地 Gemini Bridge（`127.0.0.1:3394,3393`），不可用时降级回退 ChatGPT。 |
| `AIMBA_SYNC_PR_COMPLIANCE` | 默认 `1`（合法值 `0`/`1`/`false`/`true`） | 回流 PR 合规件总开关（`scripts/ci/repo_profile.py`）；设为 `0` 可一键关闭零改动三语审计文件渲染、合规标签/正文补齐与自动修复，回退旧版行为。 |
| `AIMBA_SYNC_PR_COMPLIANCE_MAX_FILES` | 默认 `6`（范围 `[1, 16]`） | 单次零改动回流提交允许渲染的合规审计文件最大数量，超限或非法值 Fail-Closed。 |
| `AIMBA_SYNC_PR_COMPLIANCE_MAX_FILE_BYTES` | 默认 `16384`（范围 `[512, 65536]`） | 单份渲染后的合规审计文件最大 UTF-8 字节数，超限 Fail-Closed。 |
| `AIMBA_SYNC_PR_COMPLIANCE_MAX_REPAIR_ATTEMPTS` | 默认 `2`（范围 `[0, 5]`） | 对同一个已开放非合规/0-diff 回流 PR（按 `repo + pr_number + main_sha` 计数）的幂等自愈次数上限；设为 `0` 禁止自动修复既有开放 PR。 |
| `AIMBA_ROLLOVER_RETARGET_ENABLED` | 源码默认 `1`（关闭开关：`0`/`false`） | 控制跨 CST 午夜自动改基（`retarget_rollover_open_prs`）总开关；设为 `0` 时跳过扫描并输出 `status=disabled_by_env`，非法值按 Fail-Closed 视为关闭。 |
| `AIMBA_ROLLOVER_RETARGET_MAX_PRS` | 源码默认 `20`（合法范围 `[1, 100]`） | 单次 `rollover_retarget` 最多迁移的开放 PR 上限，防止突发大量改基冲击 GitHub Actions 队列；超出上限的 PR 留待下一轮继续迁移并在日志中记录 `truncated_count`，越界或非法值 Fail-Closed。 |
| `AIMBA_ROLLOVER_RETARGET_COMMENT_ENABLED` | 源码默认 `1`（关闭开关：`0`/`false`） | 控制是否在成功自动改基的 PR 上写入含 `<!-- aimba-rollover-retarget: ... -->` 标记的审计评论；评论 API 失败仅记入 `comment_failed` 告警，不将已完成的改基误判为失败。 |
| `AIMBA_EVIDENCE_CLI_SUBPROCESS_TIMEOUT_S` | 整数默认 `60`（范围 `[5, 300]`） | `publish_review_evidence.py` `prompt-check`/`submit` 调用 `git`/`gh`/`svc-gemini-receipts` 等子进程的单次超时秒数（`release_train_evidence_cli.py`），越界 fail-closed。 |
| `AIMBA_EVIDENCE_CLI_GH_MAX_RETRIES` | 整数默认 `3`（范围 `[0, 5]`，`0` 关闭重试） | 证据 CLI 调用 `gh` 遇到 502/503/超时等瞬态错误时的最大重试次数（复用 `gh_transient_retry.py`）。 |
| `AIMBA_EVIDENCE_CLI_RECEIPT_CMD` | 默认 `/usr/local/sbin/svc-gemini-receipts`（非空绝对路径） | 证据 CLI `submit` 落库与验签 Gemini 回执调用的可执行文件路径；相对路径或空值 fail-closed。 |
| `AIMBA_EVIDENCE_CLI_USE_SUDO` | 整数默认 `1`（范围 `[0, 1]`） | 控制证据 CLI 调用 `AIMBA_EVIDENCE_CLI_RECEIPT_CMD` 时是否前置 `sudo -n`（线上 `1` 走最小权限桥接；`0` 仅用于本地隔离测试）。 |
| `AIMBA_EVIDENCE_CLI_ENABLE_TARGET_PREFLIGHT` | 整数默认 `1`（范围 `[0, 1]`，`0` 关闭） | 控制证据 CLI 是否联动执行目标仓库（如 AMBA）本地的 `check_release_boarding_preflight.py` 与 `check_pr_body_path_claims.py` 交叉校验；异常时可设 `0` 快速回滚。 |
| `AIMBA_EVIDENCE_CLI_MAX_COMMENT_BYTES` | 整数默认 `65536`（范围 `[4096, 262144]`） | 证据 CLI `submit` 渲染后的 `AIMBA_REVIEW_EVIDENCE` 评论 UTF-8 字节上限，超限或越界 fail-closed。 |
| `AIMBA_VERDICT_RELAX_HYPHEN_TECH_TERMS` | 默认 `1`（仅 `0`/`1`，非法值抛 `ValueError`） | `parse_strict_final_verdict` 是否对极窄白名单技术短语（`owner-reject-isolation`、`owner-reject isolation`、`zero/no owner-reject marker(s)`，不含裸 `owner-reject`/`owner-rejected`）豁免词法误杀，同时保持其余连字符拒绝词与所有显式裁决值/多 verdict 攻击 fail-closed；设为 `0` 立即回滚旧词法。 |

---

## 六、常见阻塞日志对照与排障步骤

看到 `cycle_end` 停滞时，按日志关键字直接对症排查：

| 日志关键字 / 现象 | 含义 | 标准排查与处置步骤 |
| :--- | :--- | :--- |
| `[release-train] event=batch_floor_decision reason=empty_batch`（JSON `"batch_admission_reason": "empty_batch"`）配合 `staging_batch_summary`（`cap_deferred > 0, replayed = 0`） | 首轮抽中的提交全部冲突或已在 `main` 落地，本轮没有有效重放产出（对应 `cycle_end` 常见落点为 `action=wait_blocked:ejected_prs` 或 `action=wait_blocked:owner_rejected`） | 1. 先核对日志里的 `scripts_sha` 是否已包含 PR `#473`（`7fbf582` 及之后）；旧版本不会自动消费 `cap_deferred` 补窗。<br>2. 若已是新版本仍 `empty_batch`，说明后续 `cap_deferred` 也全部被祖先依赖或文件重叠阻断，需先修头部真实冲突。 |
| `action=wait_blocked:ejected_prs` / `atomic_unit_sibling_failed_rollback` | 某个原子组里有一条提交重放失败，同组其他兄弟提交被安全整体回滚 | 查日志里被点名的 `unit:issue:...` 和提交 SHA，先看 `git log --first-parent origin/main` 确认是否已在 `main` 落地；未落地则在当日 `release/*` 上提冲突归并补丁。 |
| `action=wait_blocked:owner_rejected` | Owner 终审明确打回当前批次 | 在日志中查对应的 Owner 拒绝原因（如缺证据、架构红线、测试未覆盖），针对性补 PR 或证据后等下一轮重审，不要硬重启绕过。 |
| `action=backoff_transient:batch_underfilled_waiting` | 批次净有效 Issue 数未达到 `AIMBA_MIN_ISSUES_PER_BATCH` 门槛，且尚未满足尾流静默窗口（`tail_drain`）或仍存在未扫描的截断提交（未合入 `release/*` 的开放 PR 不再抑制放行） | 核对 `batch_floor_decision` 中的 `net_issues` / `min` 与 `quiet_elapsed_seconds`；等待凑满阈值或经过 `AIMBA_BATCH_TAIL_DRAIN_SECONDS` 静默窗口后自动放行。 |
| `blocker_kind=main_sync_blocked` | `main` 同步回当日 `release/*` 的 `sync/main-to-release-*` PR 被阻断，需区分两类根因：<br>1. **真实 git 合并冲突**<br>2. **0 文件改动或合规件缺失触发 AMBA CI 门禁**（`sync_pr_compliance` 开启后 `main_sync` 日志会透出 `detail=compliance_applied` / `compliance_metadata_repaired` / `compliance_commit_repaired` / `compliance_repair_cap_reached` 及 Phase 0 `trusted_main_sync_commit:structural_skip`；若仍阻断，多为修复次数触顶或 `AIMBA_SYNC_PR_COMPLIANCE=0`） | 1. **真实冲突**：拉取最新 `main` 与当日 `release/YYYY-MM-DD`，完成语义解冲突并合入发布分支。<br>2. **合规件阻断**：先确认线上 `AIMBA_SYNC_PR_COMPLIANCE` 未被设为 `0` 且 `scripts_sha` 已含 Issue #485；若已触及 `AIMBA_SYNC_PR_COMPLIANCE_MAX_REPAIR_ATTEMPTS` 上限，核查 `<repo_dir>.sync-compliance-repairs.json` 与同步 PR 的标签（`no-issue-required`）、正文（`Related issue(s): NONE` 且零裸 `#NNN`；仅 0-diff 审计 PR 附带 `BILINGUAL-MANIFEST: COMPLETE` 与 `- Pairs covered:`）及 3 份纯 LF 审计文件，CI 全绿后交由 `turbo` 自动合入（**严禁 `--admin` 强合**）。 |
| `rollover_retarget_refused` | 存在开放 PR 的旧 `release/YYYY-MM-DD` 分支相对今日分支存在未合入提交（`ahead_by > 0` 或 `compare_status` 异常），列车 Fail-Closed 拒绝自动改基 | 核对日志中的 `old_base`、`new_base`、`ahead_by` 与 `open_pr_numbers`：先确认旧分支独有提交是否应进入今日分支或 `main`；合入/同步对齐后再交由列车自动改基，严禁跳过祖先校验强行改基。 |
| `ALERT [STALL_CIRCUIT_OPEN]` | 相同拓扑指纹连续多轮阻塞，触发停滞熔断告警 | 列车已确认单纯重试无法自愈；必须先按上述阻塞日志定位根因，解决并推进分支 SHA 后熔断自动解除。 |
| `[turbo] event=owner_gate_bg_tick` | 长周期运行期间后台 `owner-gate-bg` 保活巡检完成一拍，记录 `branch`、`tick_index`、`auto_merged` 与 `stale_reruns` | 正常反饥饿保活遥测；若长周期内连续多拍 `auto_merged=0` 且存在待合 PR，可排查目标 PR 的 CI 状态、收据签名或 `main_sync_wait_mode` 是否处于只读等待态。 |
| `skip_reason=ref_update_lock_busy` | 后台 `owner-gate-bg` 准备执行自动 Squash 合入时，主进程 Phase 2 正持有 `<lock_file>.ref-update.lock` 推进 `main`/`release/*` ref，本次合入非阻塞跳过 | 正常跨进程互斥保护；待 Phase 2 完成 `git push` 释放窄锁后，下一拍 `owner-gate-bg` 会自动重试合入，无需人工介入。 |
| `event=stale_check_rerun` / `event=stale_check_rerun_cap_reached` | 检测到失败的 `pr-gate.yml` 早于最新合法回执或 2/2 Review Evidence 并触发幂等重跑，或同一 `head_sha` 重跑次数达到 `AIMBA_OWNER_GATE_STALE_RERUN_MAX_PER_HEAD` 上限 | `stale_check_rerun` 属于正常自愈，等待重跑绿灯后下拍自动合入；若出现 `stale_check_rerun_cap_reached`，说明同一 `head_sha` 多次重跑仍失败，须检查 `pr-gate.yml` 真实报错而非继续自动重试。 |
| `circuit-open-*.json` 存在（`cso` 仓） | 合入后自动部署 `so-mcp` 失败，单 PR 列车已熔断停发 | 检查 `so-mcp` 服务日志与健康检查，修复线上故障确认恢复正常后，按 `vm43-ops` 流程清理熔断状态。 |

### 历史老 PR 阻断处置铁律
遇到历史老提交验签失败或重放冲突时，**先查当前 `release/YYYY-MM-DD` 和 `main` 的最新头部**，确认该问题是否已经在后续提交里修复或归并；如果已经落地，直接在当前分支头部做归并补丁或补验签，不要回头折腾早已过时的老 SHA。

---

## 七、实战踩坑与不可拆除的安全护栏（附源码定位）

以下 10 条均来自 2026-12-24 至 2026-12-25 线上真实故障与生产实战复盘，改动对应模块或操作发布列车时必须守住：

1. **合入 `release/*` 的 PR 常缺 `closingIssuesReferences`，不能只靠该字段算 Issue 名额**
   - **对应模块**：`scripts/ci/_release_train_batch_floor.py`（`extract_item_issue_keys`）、`scripts/ci/release_train_issue_binding.py`（`extract_linked_issue_numbers`）、`scripts/ci/_release_train_issue_bundle.py`
   - **实证现象**：按 30 个 Issue 配置批次上限时，批次被误截断为 `prepared=64 -> verified=31 + cap_deferred=33`。
   - **原因与护栏**：GitHub 只对合入默认分支（`main`）的 PR 稳定自动填充 `closingIssuesReferences`，合入 `release/*` 时经常为空。提取 Issue 号必须同时解析 PR 标题和正文中的 Issue 引用，并显式排除 PR 自引用（`#<PR号>`）。

2. **老提交 + 补验签文档/补丁的原子组只能按 1 个名额计费**
   - **对应模块**：`scripts/ci/_release_train_batch_floor.py`（`bill_unit_issue_quota`）、`scripts/ci/_release_train_attested_replay.py`、`scripts/ci/_release_train_issue_bundle.py`
   - **原因与护栏**：无 Issue 元数据的原子/补验签组合若按提交条数逐条扣名额，会严重挤压正常 Issue 窗口。这类组合必须整体只占 1 个名额，单批物理提交数膨胀由 `AIMBA_HARD_MAX_COMMITS_PER_BATCH`（默认公式 `max(effective_max * 4, 120)`、上限 `1000`，线上 50 Issue 时为 `200`）兜底。

3. **批次名额口径必须在初筛、截断与 Plan Z 流式补位全链路统一**
   - **对应模块**：`scripts/ci/release_train_selection_replay.py`（`_audit_with_isolation_slot_budget`，初筛隔离补位）、`scripts/ci/_release_train_attested_replay.py`（`truncate_prepared_batch`，批次截断）、`scripts/ci/_release_train_integration_sync.py`（`_stream_top_up_waves`，Plan Z 统一流式补位波次引擎）、`scripts/ci/_release_train_combine_commit.py`（`_run_replay_pass`，Pass 1/Pass 2 共享重放通道）。
   - **护栏**：全链路必须统一按“不同有效 Issue / 原子组”计数，严禁只在局部环节改口径导致上下游配额错位。

4. **存在 `cap_deferred` / `pending` 候选时，首轮 `replayed=0` 不得直接 `empty_batch` 退出**
   - **对应模块**：`scripts/ci/_release_train_integration_sync.py`（`_stream_top_up_waves`）、`scripts/ci/_release_train_conflict_reconciliation.py`（`partition_convergence_conflicts`）
   - **护栏**：首轮选中的提交全部冲突或被跳过时，必须由 `_stream_top_up_waves` 按序消费 `carry_over` 与后续 `pending` 候选流式补位，同时严格维持 5 路划分守恒（不丢任何候选）、合并原子组闭包切分（`partition_convergence_conflicts`）及祖先/文件重叠阻断与原子回滚不变量。

5. **反向合并预检在非连续截断时退回检查整条 `release/*` 分支是故意的安全底线**
   - **对应模块**：`scripts/ci/release_train_selection_replay.py` → `scripts/ci/_release_train_integration_sync.py`（`_resolve_partial_batch_convergence_ref`）→ `scripts/ci/release_train_git_utils.py`
   - **护栏**：批次前缀有提交被提前拦截导致区间不连续时，退回整条分支检查是 fail-closed 防漏检机制，严禁为了绕过单个被拦提交而拆除。

6. **排障先拿日志与 `git log --first-parent` 实证，严格区分“列车调度卡死”与“业务真冲突”**
   - **护栏**：不要凭印象反复重跑，也不要把业务代码真冲突误改到调度器里绕过。

7. **`Aimba-Combine-With-Commit` 冲突/踢出收敛闭环与回执格式硬约束**
   - **对应模块**：`scripts/ci/_release_train_combine_commit.py`、`scripts/ci/publish_review_evidence.py`、`scripts/ci/release_train_common.py`（`parse_strict_final_verdict`）、`oahcom/vm43-ops` `bin/svc-gemini-receipts`
   - **护栏**：
     - PR 正文与提交信息 `%B`（subject+body）必须字节级一致地携带 `Aimba-Combine-With-Commit: <40位hex>` trailer（禁止写入 commit subject；单原子组最多 `MAX_COMBINE_UNIT_COMMITS - 1 = 5` 个目标提交）。
     - Schema V2 `AIMBA_REVIEW_EVIDENCE` 必须配套声明 `combine_with_commits` 与 `verified_pr_body_sha256`。
     - 推荐统一使用 `publish_review_evidence.py prompt-check` 与 `submit` 完成预检、回执落库/验签（自动调用 `svc-gemini-receipts` 并保证 `reviewer_slot` 为 `"reviewer_1"`/`"reviewer_2"`）、HTML `-->` 安全转义与同 `head_sha` 幂等发评；审核回复末尾必须独立成行输出 `FINAL_VERDICT: APPROVE`（禁止在同一行追加解释文字；正文中的独立连字符技术词如 `Owner-Reject Isolation` 已被精确豁免，且可通过 `AIMBA_VERDICT_RELAX_HYPHEN_TECH_TERMS=0` 回滚）。

8. **阻断/隔离标签与 Owner 拒绝隔离语义不可混用**
   - **对应模块**：`scripts/ci/owner_rejection.py`、`scripts/ci/release_train_common.py`（`owner_reject_isolation_comment_state`）、`scripts/ci/_release_train_attestation_helpers.py`（`_has_hard_non_convergeable_label`）、`scripts/ci/_release_train_integrated_conflict_guard.py`（`NEEDS_OWNER_TRIAGE_LABEL`）
   - **护栏**：
     - `release-ejected`：**严禁人工摘除该标签强行重试**；必须通过合规的 `Aimba-Combine-With-Commit` 归并补丁或独立替代 PR 解决根因。
     - `needs-owner-triage`：临时隔离标签，用于在个别损坏/死锁原子组卡住队列时先放行健康下游批次；根因修复或归并就绪后必须及时移除，不可长期遗留。
     - `<!-- aimba-owner-reject-isolation: ... -->`：Owner 终审打回写入的硬不可收敛隔离标记，**不能**通过 `Aimba-Combine-With-Commit` 恢复，必须另提独立替代 PR 解决。

9. **`AIMBA_REVIEW_EVIDENCE` 中 `worker_session` 的双校验器命名陷阱**
   - **对应模块**：`scripts/ci/release_train_receipt_ledger.py`（`verify_review_sessions_with_providers`）、`scripts/ci/release_train_common.py`（`NON_CHATGPT_WORKER_RE`、`CANONICAL_NON_CHATGPT_WORKER_RE`）、`scripts/ci/publish_review_evidence.py`、AMBA 仓 `scripts/ci/check_release_boarding_preflight.py`（`NAMED_WORKER_SESSION_RE`）
   - **原因与护栏**：`verify_review_sessions_with_providers` 遇到纯 UUID 格式的 `worker_session` 时会按 `worker_is_uuid=True` 查询 ChatGPT `so-mcp` 的 `chatgpt_jobs` 表，导致非 ChatGPT worker（Gemini / OpenCode / Antigravity 子代理）报错 `has no succeeded execution record in so-mcp`；同时 AMBA 仓 `check_release_boarding_preflight.py` 会拒绝 `gemini:`（冒号）与未识别前缀（如 `flash-worker-*`、`independent-coldstart-*`）。服务端保留对历史已合入 `gemini:*` 证据的兼容，但新发证据通过 `publish_review_evidence.py prompt-check`/`submit` 默认强制安全交集 `CANONICAL_NON_CHATGPT_WORKER_RE`（`^(?:gemini|opencode)-[a-z0-9][a-z0-9._-]{2,63}$`），例如 `gemini-<suffix>` 或 `opencode-<suffix>`（禁止占位符后缀）。

10. **未合入 `release/*` 的开放 PR 与批次提交阈值解耦（Issue #482）**
    - **对应模块**：`scripts/ci/_release_train_batch_floor.py`（`_check_bypass`、`evaluate_batch_floor`、`evaluate_run_batch_floor`）
    - **原因与护栏**：历史版本曾因当日分支存在未绿开放 PR（`open_pr_count_on_today_branch != 0`）抑制 `exhausted_with_blockers` 与 `tail_drain`，导致已合入的健康提交长期滞留在 `batch_underfilled_waiting`。自 Issue #482 起，未合入 `release/*` 的开放 PR 不再影响提交阈值、尾流放行与重试倒计时（仅顺延至下一班列车），AMBA 默认批次阈值同步提升至 `50` 个不同有效 Issue（物理硬上限自动缩放为 `200`）。

---

## 八、操作红线（严禁事项）

1. **严禁绕过保护机制**：不得手动强推 `refs/heads/main`，不得在无授权流程下永久关闭 `lock_branch` 或跳过 CI / Owner 门禁。
2. **严禁直接手改线上 systemd 单元**：必须走 `oahcom/vm43-ops` 版本库变更并由管理员执行 `apply.sh`。
3. **严禁在 `vm-43-ubuntu` 上全局执行 `gh auth switch`**：机器上多服务共用默认 `gh` 环境，需要高权限 Token 时只在单条命令子 shell 内临时注入 `GH_TOKEN`。

# 发布列车使用、运维与排障手册（Release Train Manual）

本文档是 `oahcom/aimba-release-train` 的实战使用与运维手册，覆盖：**怎么上车、线上怎么跑、参数怎么配、卡住怎么查日志排障、以及不能碰的踩坑红线**。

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

## 三、线上日常运维与常用排查命令（`vm-43-ubuntu`）

### 1. 关键目录与状态文件
- **拉取与快照执行入口**：`/opt/aimba-release-train/run_from_main.sh`（启动时从 `oahcom/aimba-release-train` 的 `main` 稀疏拉取 `scripts/ci`、`scripts/ops`、`14-ai-development/prompts` 到缓存目录 `/var/lib/aimba-release-train/main-scripts`，再物化为不可变快照 `/var/lib/aimba-release-train/main-scripts-snapshots/<HEAD_SHA>` 并从该快照执行，避免运行中途被并发同步覆盖）。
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

> **版本生效提醒**：`aimba-release-train-turbo.service` 是 `Type=simple` 常驻进程，内部跑 `run_forever()` 循环。往 `oahcom/aimba-release-train` 的 `main` 合入新修复后，如果日志里的 `scripts_sha=` 仍停在旧 SHA，需要按 `vm43-ops` 运维规范重启服务让 `run_from_main.sh` 拉取新版本。**严禁直接手改 `/etc/systemd/system/`**，所有服务配置变更必须先改 `oahcom/vm43-ops` 仓库再执行 `apply.sh`。

---

## 四、核心环境变量与实际影响

以下为线上 `aimba-release-train-turbo.service` 和核心模块最常调的参数：

| 环境变量 | 当前线上/默认值 | 实际作用与调整影响 |
| :--- | :--- | :--- |
| `AIMBA_MAX_COMMITS_PER_BATCH` | 线上 `30` | 单批最多装入多少个**不同有效 Issue / 原子组**（名字历史沿用 `COMMITS`，实际已按 Issue/原子组口径计费，兼容 `AIMBA_MAX_ISSUES_PER_BATCH`）。调大吞吐更高，但单批冲突面和审批成本变大。 |
| `AIMBA_HARD_MAX_COMMITS_PER_BATCH` | 默认公式 `max(effective_max * 4, 120)`，上限 `1000`（线上 30 Issue 时为 `120`） | 物理提交条数的绝对硬上限（`_release_train_attested_replay.py`），防止某几个大 Issue 包含过多提交把单批撑爆；非法值或越界 fail-closed。 |
| `AIMBA_MIN_ISSUES_PER_BATCH` | 未配置且 `max_commits > 1` 时默认等于 `AIMBA_MAX_COMMITS_PER_BATCH`（线上即 `30`）；显式设 `0` 才关闭 | 批次最小发车门槛（`_release_train_batch_floor.py`），配合 `AIMBA_BATCH_TAIL_DRAIN_SECONDS`（默认 `300s`）使用；未凑够且未到尾流放行窗口时进入 `batch_underfilled_waiting` 等待新 PR，避免频繁小批空耗审批。 |
| `AIMBA_MAX_CAP_DEFERRED_REFILL_ROUNDS` | 默认 `8`，允许范围 `[0, 64]`（非法值 fail-closed） | 首轮重放剔除冲突或空提交后，从 `cap_deferred` 截留池向后补窗的最大轮数（`_release_train_integration_sync.py`），防止无限循环。 |
| `AIMBA_ISOLATE_UNVERIFIED_INTEGRATED` | 线上 `1` | 开启后遇到未通过验签的已合入提交会将其隔离跳过，不让单颗坏提交卡死整条发布分支。 |
| `AIMBA_DEFER_PHASE0_CI` | 线上 `1` | 延迟部分 Phase0 校验以加快批次筛选与重放反馈。 |
| `AIMBA_OWNER_GATE_MAX_PRS_PER_CYCLE` | 源码默认 `2`（上限 `50`），线上 systemd 配置为 `10` | 每轮 `owner_gate` 最多扫描处理的候选 PR 数量（`owner_gate_state.py`），控制 GitHub API 速率和单轮耗时。 |
| `AIMBA_EVAL_PROVIDER` | 线上 `gemini_with_chatgpt_fallback` | Owner 评审执行引擎；优先走本地 Gemini Bridge（`127.0.0.1:3394,3393`），不可用时降级回退 ChatGPT。 |

---

## 五、常见阻塞日志对照与排障步骤

看到 `cycle_end` 停滞时，按日志关键字直接对症排查：

| 日志关键字 / 现象 | 含义 | 标准排查与处置步骤 |
| :--- | :--- | :--- |
| `[release-train] event=batch_floor_decision reason=empty_batch`（JSON `"batch_admission_reason": "empty_batch"`）配合 `staging_batch_summary`（`cap_deferred > 0, replayed = 0`） | 首轮抽中的提交全部冲突或已在 `main` 落地，本轮没有有效重放产出（对应 `cycle_end` 常见落点为 `action=wait_blocked:ejected_prs` 或 `action=wait_blocked:owner_rejected`） | 1. 先核对日志里的 `scripts_sha` 是否已包含 PR `#473`（`7fbf582` 及之后）；旧版本不会自动消费 `cap_deferred` 补窗。<br>2. 若已是新版本仍 `empty_batch`，说明后续 `cap_deferred` 也全部被祖先依赖或文件重叠阻断，需先修头部真实冲突。 |
| `action=wait_blocked:ejected_prs` / `atomic_unit_sibling_failed_rollback` | 某个原子组里有一条提交重放失败，同组其他兄弟提交被安全整体回滚 | 查日志里被点名的 `unit:issue:...` 和提交 SHA，先看 `git log --first-parent origin/main` 确认是否已在 `main` 落地；未落地则在当日 `release/*` 上提冲突归并补丁。 |
| `action=wait_blocked:owner_rejected` | Owner 终审明确打回当前批次 | 在日志中查对应的 Owner 拒绝原因（如缺证据、架构红线、测试未覆盖），针对性补 PR 或证据后等下一轮重审，不要硬重启绕过。 |
| `action=backoff_transient:batch_underfilled_waiting` | 批次净有效 Issue 数未达到 `AIMBA_MIN_ISSUES_PER_BATCH` 门槛，处于暂态退避等待凑批 | 正常凑批等待；确认 `batch_floor_decision` 中的 `net_issues` / `min` 与 `AIMBA_BATCH_TAIL_DRAIN_SECONDS`（默认 `300s`），待新 PR 合入或达到尾流放行窗口后自动推进。 |
| `blocker_kind=main_sync_blocked` | `main` 同步回当日 `release/*` 存在真实合并冲突或门禁失败 | 拉取最新 `main` 与当日 `release/YYYY-MM-DD`，人工/子代理完成语义解冲突并提 PR 合入发布分支。 |
| `ALERT [STALL_CIRCUIT_OPEN]` | 相同拓扑指纹连续多轮阻塞，触发停滞熔断告警 | 列车已确认单纯重试无法自愈；必须先按上述 4 类日志定位根因，解决并推进分支 SHA 后熔断自动解除。 |
| `circuit-open-*.json` 存在（`cso` 仓） | 合入后自动部署 `so-mcp` 失败，单 PR 列车已熔断停发 | 检查 `so-mcp` 服务日志与健康检查，修复线上故障确认恢复正常后，按 `vm43-ops` 流程清理熔断状态。 |

### 历史老 PR 阻断处置铁律
遇到历史老提交验签失败或重放冲突时，**先查当前 `release/YYYY-MM-DD` 和 `main` 的最新头部**，确认该问题是否已经在后续提交里修复或归并；如果已经落地，直接在当前分支头部做归并补丁或补验签，不要回头折腾早已过时的老 SHA。

---

## 六、实战踩坑与不可拆除的安全护栏（附源码定位）

以下 6 条均来自 2026-12-24 线上真实故障复盘，改动对应模块时必须守住：

1. **合入 `release/*` 的 PR 常缺 `closingIssuesReferences`，不能只靠该字段算 Issue 名额**
   - **对应模块**：`scripts/ci/_release_train_batch_floor.py`（`extract_item_issue_keys`）、`scripts/ci/release_train_issue_binding.py`（`extract_linked_issue_numbers`）、`scripts/ci/_release_train_issue_bundle.py`
   - **实证现象**：按 30 个 Issue 配置批次上限时，批次被误截断为 `prepared=64 -> verified=31 + cap_deferred=33`。
   - **原因与护栏**：GitHub 只对合入默认分支（`main`）的 PR 稳定自动填充 `closingIssuesReferences`，合入 `release/*` 时经常为空。提取 Issue 号必须同时解析 PR 标题和正文中的 Issue 引用，并显式排除 PR 自引用（`#<PR号>`）。

2. **老提交 + 补验签文档/补丁的原子组只能按 1 个名额计费**
   - **对应模块**：`scripts/ci/_release_train_batch_floor.py`（`bill_unit_issue_quota`）、`scripts/ci/_release_train_attested_replay.py`、`scripts/ci/_release_train_issue_bundle.py`
   - **原因与护栏**：无 Issue 元数据的原子/补验签组合若按提交条数逐条扣名额，会严重挤压正常 Issue 窗口。这类组合必须整体只占 1 个名额，单批物理提交数膨胀由 `AIMBA_HARD_MAX_COMMITS_PER_BATCH`（默认公式 `max(effective_max * 4, 120)`、上限 `1000`，线上 30 Issue 时为 `120`）兜底。

3. **批次名额口径必须在 4 处逻辑全链路统一**
   - **对应模块**：`scripts/ci/release_train_selection_replay.py`（`_audit_with_isolation_slot_budget`，初筛隔离补位）、`scripts/ci/_release_train_attested_replay.py`（`truncate_prepared_batch`，批次截断）、`scripts/ci/_release_train_integration_sync.py`（`refill_cap_deferred_window`，截留重放补窗）、`scripts/ci/release_train_selection_replay.py` 与 `scripts/ci/_release_train_issue_bundle.py`（`partition_top_up_atomic_units`，重放失败后补位）。
   - **护栏**：四处必须统一按“不同有效 Issue / 原子组”计数，严禁只在其中一处改口径导致上下游配额错位。

4. **存在 `cap_deferred` 截留池时，首轮 `replayed=0` 不得直接 `empty_batch` 退出**
   - **对应模块**：`scripts/ci/_release_train_integration_sync.py`（`refill_cap_deferred_window`）
   - **护栏**：首轮选中的提交全部冲突或被跳过时，必须按序从 `cap_deferred` 补窗重放，同时严格维持 5 路划分守恒（不丢任何候选）及祖先/文件重叠阻断与原子回滚不变量。

5. **反向合并预检在非连续截断时退回检查整条 `release/*` 分支是故意的安全底线**
   - **对应模块**：`scripts/ci/release_train_selection_replay.py` → `scripts/ci/_release_train_integration_sync.py`（`_resolve_partial_batch_convergence_ref`）→ `scripts/ci/release_train_git_utils.py`
   - **护栏**：批次前缀有提交被提前拦截导致区间不连续时，退回整条分支检查是 fail-closed 防漏检机制，严禁为了绕过单个被拦提交而拆除。

6. **排障先拿日志与 `git log --first-parent` 实证，严格区分“列车调度卡死”与“业务真冲突”**
   - **护栏**：不要凭印象反复重跑，也不要把业务代码真冲突误改到调度器里绕过。

---

## 七、操作红线（严禁事项）

1. **严禁绕过保护机制**：不得手动强推 `refs/heads/main`，不得在无授权流程下永久关闭 `lock_branch` 或跳过 CI / Owner 门禁。
2. **严禁直接手改线上 systemd 单元**：必须走 `oahcom/vm43-ops` 版本库变更并由管理员执行 `apply.sh`。
3. **严禁在 `vm-43-ubuntu` 上全局执行 `gh auth switch`**：机器上多服务共用默认 `gh` 环境，需要高权限 Token 时只在单条命令子 shell 内临时注入 `GH_TOKEN`。

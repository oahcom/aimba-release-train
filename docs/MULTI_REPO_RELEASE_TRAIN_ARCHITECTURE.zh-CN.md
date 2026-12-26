# 多仓库统一发布列车与 AMBA 规范下放架构设计（Multi-Repo Release Train Architecture）

> **English counterpart / 英文对应文档：** [MULTI_REPO_RELEASE_TRAIN_ARCHITECTURE.en.md](MULTI_REPO_RELEASE_TRAIN_ARCHITECTURE.en.md)
>
> - **总需求 Issue**：`oahcom/aimba-release-train#496`
> - **宿主机运行面联动 Issue**：`oahcom/vm43-ops#205`
> - **设计状态**：【架构设计 v1.5（已完成本地 Gemini 对抗审稿 + 四轮独立冷启动子代理跨三仓全链路审计，封口 OIDC 多仓分流 / `CleanupWAL` / 全库 9 处 `load_required_checks` / PR Gate 双向契约 / 既有 env 复用 / `complexity-budget.json` 棘轮 / 基线目录规范）/ 未合入 `main`，线上运行态零变更】
> - **基线锚点（2026-12-26）**：
>   - `oahcom/aimba-release-train` `origin/main`：`8308cd8600a1600d90af05e8fd1dff1a66e3b9c6`（含 `#497`、`#499`、`#501`）
>   - `oahcom/vm43-ops` `origin/main`：`de249497a930b47aac5f774ea1fb92e9a7d8afc9`

---

## 1. 背景、【线上现状】与 L0 不可破坏不变量

### 1.1 【线上现状】精确盘点
当前生产环境虽已通过 `#320` 与 `oahcom/vm43-ops#160` 确立 `oahcom/aimba-release-train` 为全生产唯一统一发布列车，并落地了 `scripts/ci/repo_profile.py` 与 3 份静态 Profile，但完整 AMBA 发布列车能力（Owner Gate、Stage 1→Stage 2 物理盲审、OIDC 实时触发、Provenance 溯源验签、基线摘要、多仓状态隔离）仍仅服务 AMBA 单仓：

1. **现役 Profile 现状**：
   - `oahcom/AiMemoryBrainArchitecture`（`enabled: true`）：`daily_batch_ff` + 11 位 Owner（A–K）+ `aimba_digest` + Turbo 常驻。
   - `oahcom/chatgpt-session-ops`（`enabled: true`）：`single_pr_squash` + 仅 2×2 `gemini_receipts` + `so-mcp` 自动部署熔断（无 Owner Gate、无 OIDC 触发）。
   - `oahcom/aimba-release-train`（`enabled: false`）：`single_pr_squash` + 无审查证据门禁。
2. **源码级实测的 7 类单仓硬编码阻塞点**：
   - **Owner 字母与结构硬编码**：`owner_scope_roster.py:84-87`（v2 强校验 `"J"`/`"K"` 存在、L333 硬编码 `B–K`）、`_owner_approval_hmac.py:47,370`（`^[A-K]$`）、`release_train_receipt_ledger.py:67-68,222`（`[A-K]`）、`owner_verdict.py:387,738-764,1445`（`owner[ \t]+[a-k]` 冲突扫描 + 默认回退 AMBA）、`_owner_approval_stage.py:143,183,211,230`（硬编码 `Owner B–K` 且将 AMBA 专属历史噪音豁免 `AID-2027-018` / `Work Item manifest schema` 写死在协议正文）。
   - **合并模式与评审门禁耦合**：`repo_profile.py:215-253` 强制 `single_pr_squash` 只能用 `gemini_receipts`，禁止挂接 `owner_gate_and_review_evidence` 与 `require_linked_issue`。
   - **单租户运行态文件、克隆目录、CleanupWAL 与基线路径**：`owner_gate_state.py:667`（`pr_owner_gate_attempts.json`）、`_release_train_integrated_conflict_guard.py:21`（`integrated_conflict_replay_state.json`）、`_release_train_turbo_lifecycle.py:347-351` & `_release_train_turbo_helpers.py:544,582-583`（共用单一 `/var/lib/aimba-release-train/aimba-sync-repo` 并互相 `git remote set-url origin` 踩踏）、`_release_train_promotion_split_helpers.py:223-238,321-330,502-559`（多仓共享 `pending-cleanup/` 且 `CleanupWAL` 未写入 `"repo"` 字段致崩溃 GC 跨仓误清）、`release_train_turbo.py:164` / `chatgpt_eval_dispatch.py:64,184` / `release_train_preflight.py:24` 强绑定 `/var/lib/aimba/baseline_digest.md`（及 AMBA 专属三键）、`mirror.git`、`status.json`。
   - **OIDC 触发网关单仓耦合与单 PR 控制链断点**：`owner_gate_http_trigger.py:75,94,111,195,249,346,363-367,388` 仅支持单一 `allowed_repository` 与单一 `self.attempt_state_path`、无 `__main__` 独立入口且内嵌于 AMBA Turbo 进程独占 `127.0.0.1:8794`；其调用的 `owner_gate_state.py:253-265`（`is_eligible_release_pr`）硬校验 `RELEASE_BRANCH_RE.fullmatch(base_ref)`（仅放行 `release/YYYY-MM-DD`，100% 误拒目标 `main` 的 7 个单 PR 仓与 `vm43-ops`）；宿主机 `vm43-ops:opt/aimba-release-train/run_from_main.sh:60-66` 入口白名单仅放行 `release_train.py|release_train_turbo.py` 直接拒启 `owner_gate_http_trigger.py`。
   - **跨仓 `required_ci` 回退漏洞（全库实测 9 处非测试调用点 + 函数内部 AMBA 回退）**：除 4 处无参调用（`release_train_locking.py:210,415`、`release_train_stages.py:74,145`）外，另有 5 处带 `repo_root` 调用（`_release_train_auto_merge.py:759`、`_release_train_turbo_helpers.py:656`、`release_train_main_sync.py:884`、`release_train_preflight.py:303`、`release_train_stages.py:222`）；函数内部 `release_train_common.py:571-588` 对 `inline_checks` 仓强查缺失的 `main-required-contexts.json` 会直接抛 `RuntimeError`，且 `release_train_selection.py:92,96` 在缺失 `origin/main` 时静默回退控制面 AMBA 配置或硬编码 `REQUIRED_CHECKS`（历史成因：早期仅 AMBA 单仓使用 `repo_origin_main_file`）；同源单仓硬编码还见于 `pr_preflight_cli.py:398,872`（默认读控制面 `DEFAULT_CONFIG_PATH`）与 `_pr_owner_gate_dispatch.py:532`（硬编码 `origin/main^{commit}`）。
   - **HMAC v1 缺显式 `repo` 绑定 & PR Gate 客户端契约脱节**：`_owner_approval_hmac.py:51-55,338-351` 表结构与 HMAC 签名载荷未包含 `repo` 字段；`release_train_pr_gate.py:254-276` 上报 `/v1/provenance/verify` 时未发 `repo` 与 `github_sha`、L175-179 仍硬拒 Gemini 回执，且 L201-202 遗留无条件无限自递归死函数 `_attach_supersedes_and_body_sha`（commit `e227356c` / PR `#414`）。
   - **宿主机单租户瓶颈**：`vm43-ops:opt/provenance-verifier/config.py:14,41-42`（全文共 65 行）仅允许单仓且 `server.py:210` 丢弃 `verify_token` 返回的 `claims`、`provenance.py:891,906,966,981` 全用单仓 `config.allowed_repository`、`bin/aimba-pr-preflight-stamp:65,68,75,103,604` 白名单仅含 AMBA、`systemd/aimba-lock-watchdog.service:29` 硬编码 3 仓、`opt/aimba-release-train/run_from_main.sh:60-66` 仅放行 2 个入口。

### 1.2 L0 不可破坏不变量（承接 `#320`、`#353`、`vm43-ops#160`）
1. **单向无环信任链 DAG**：`[root/sudo 人工审批] -> oahcom/vm43-ops -> oahcom/aimba-release-train -> 全部活跃业务仓`。
2. **`oahcom/vm43-ops` 零自动合入与零改锁红线**：`FORBIDDEN_AUTO_MERGE_REPOS = frozenset({"oahcom/vm43-ops"})` 保持不可配置化硬校验；`vm43-ops` 仅允许只读 PR Owner Gate 预审评论，严禁进入自动合并、分支解锁、看门狗或 `svc-deploy` 自动链路。
3. **`aimba-release-train-turbo` 不做自动回滚**：回滚走 GitHub `main` revert + `svc-deploy` 重新物化不可变快照。
4. **窄契约解耦 `vm43-ops` ↔ `aimba-release-train`**：宿主机侧只守通用 systemd 进程不变量 + 版本化 `[aimba-health-v1]` 周期探针，不耦合列车内部细节日志。
5. **`chatgpt-session-ops`（`so-mcp`）轻传输红线**：零业务控制面 SQLite 表、零本地熔断开关。
6. **不下放 AMBA 纯架构仓专有门禁**：代码仓不引入 `GOV-DOC-001/002` 文档元数据、`AID-2026-*` Work Item 清单与 blob pin、`BMCP conformance`、`pure-arch-guard`、24 条内存脑不变量。
7. **反过度工程与代码卫生红线**：新增生产模块严格 `< 1,000` 行；禁止对 SQLite 主库/`-wal`/`-shm`/`-journal` 裸调 `os.open/os.close`；所有运行参数走有界环境变量（禁止硬编码与无上限）；常驻服务完成门槛为“忙态重启 cgroup 清零 + 真实业务周期产出日志”。

### 1.3 关键专业名词释义（Glossary）

| 专业名词 | 一句话通俗释义 |
| :--- | :--- |
| **Fail-Closed（安全关闭）** | 遇到配置缺失、越界、超时或校验异常时一律拒绝放行并显式报错，绝不静默降级或回退宽松默认值。 |
| **OIDC / `aud` / `jti` / `workflow_ref` / `job_workflow_ref`** | GitHub Actions 签发的短期 RS256 JWT 身份令牌：`aud` 限定目标端点受众；`jti` 为一次性防重放编号；`workflow_ref` 标识调用方工作流及 PR 引用；`job_workflow_ref` 标识实际执行的 40 位 SHA 固定 Reusable Workflow。 |
| **`claims["sha"]` vs `head.sha`** | `pull_request` 事件下 OIDC `claims["sha"]` 是 GitHub 自动生成的临时合并提交 SHA（`github.sha`），而 `head.sha` 是 PR 源分支顶端提交 SHA（`github.event.pull_request.head.sha`），二者语义不同不可混比。 |
| **HMAC 域分离** | 在消息认证码（HMAC-SHA256）签名载荷中显式编入版本号与 `repo` 域标识，防止 A 仓签章跨仓重放到 B 仓。 |
| **SQLite `WAL + BEGIN IMMEDIATE`** | `WAL`（写前日志）允许并发读写，`BEGIN IMMEDIATE` 在事务开始即获取写锁，避免并发升级写锁触发 `SQLITE_BUSY` 死锁。 |
| **`flock` / `O_CLOEXEC` / `PGID` / `KillMode=control-group`** | `flock` 为内核文件锁，`O_CLOEXEC` 防止 `exec` 子进程继承锁句柄；`PGID` 仅限同 UID 子进程组收割，跨 UID 或 `setsid()` 生产常驻树统一由 Linux cgroup（`KillMode=control-group`）内核原子清零。 |
| **`CleanupWAL`** | 列车运行前将临时目录与远端临时分支原子落盘的清理预写日志，遇 `SIGKILL` 强杀后由下次启动 GC 幂等清理残留。 |
| **SLOC / CC / 棘轮（Ratchet）** | `SLOC` 为非空非注释有效代码行数，`CC` 为圈复杂度；棘轮指只允许下降/持平、不得突破 `complexity-budget.json` 上限的 CI 静态门禁。 |
| **`daily_batch_ff` vs `single_pr_squash`** | 前者按日汇集 PR 到 `release/YYYY-MM-DD` 批量 Fast-Forward 晋升 `main`；后者单 PR 经门禁后直接 Squash 合入 `main`。 |
| **11 问 vs 12 问** | `require_eleven_questions`（11 问）指 PR 正文提交前自检合规门禁；Owner 12 问指控制面全局审阅契约要求各 Owner 在审批时逐项核验的 12 条根因审计问题。 |

---

## 2. 已拍板的 7 项核心架构决策（结果 + 理由 + 全部候选选项）

| # | 决策主题 | 全部候选选项 | 最终决策 | 决策理由 |
| :-: | :--- | :--- | :--- | :--- |
| D1 | 活跃仓库纳管边界 | A. 全量 29 仓一刀切<br>B. 仅 `repo-baselines.json` 9 仓<br>C. 核心 10 活跃仓 + 2 观察仓，排除 18 仓 | **采用 C** | 18 个排除仓均为停更仓、0 提交空仓、一次性实验仓或未魔改上游 Fork；`opencode-supervisor` 为活跃私有仓需补录 |
| D2 | 下放规范范围 | A. 全量照搬 AMBA 40 wf + 220 脚本<br>B. 仅下放 CSO 极简版（无 Owner Gate）<br>C. 下放完整 6 大发布列车治理内核，剥离纯架构文档专有门禁 | **采用 C** | 完整兑现定制 Owner 审批/双审 V2/OIDC/看门狗/预检能力，避免代码仓被 `GOV-DOC` 与强双语门禁卡死 |
| D3 | 合并模式与门禁解耦 | A. 全仓强制 `daily_batch_ff`<br>B. 全仓强制 `single_pr_squash`<br>C. 解耦合并形态与评审门禁，双模式均支持完整 Owner Gate | **采用 C** | 2 个大仓（AMBA、`AiMemoryBrain`）用 `daily_batch_ff`；7 个业务仓用 `single_pr_squash + Owner Gate` 免每日分支同步摩擦；`vm43-ops` 仅只读预审 |
| D4 | 定制 Owner 配置真相源 | A. 全放控制面 `aimba-release-train`<br>B. 全放目标仓无共享<br>C. 全局契约/12 问/Schema v3 在控制面，定制路由与提示词在目标仓 `origin/<default_branch>` | **采用 C** | 目录边界随业务仓演进，单真相源避免跨两仓改配置；从可信 `origin/main` 读取防 PR 篡改自身规则 |
| D5 | 仓库侧 CI 门禁分发 | A. 逐仓拷贝 10 份校验脚本<br>B. Git Submodule<br>C. 公开仓 `aimba-release-train` 固定 40 位 SHA 的 Reusable Workflows + 目标仓薄入口 | **采用 C** | 消除 10 份拷贝漂移与每次安全修补连提 10 PR 的维护灾难 |
| D6 | 宿主机运行拓扑 | A. 每仓独立端口+改 nginx+独立常驻进程<br>B. 10 仓单进程串行循环<br>C. 独立多仓 OIDC 网关(`8794`) + 多仓 `provenance-verifier`(`8793`) + 仅 2 大仓 `turbo@` 模板 + 1 个统一 `single-pr` 定时巡检器 + 统一基线摘要同步 | **采用 C** | 避免 23+ systemd 单元过度设计（`#353`）：仅 2 个大仓保留常驻 `turbo@`，7 个单 PR 仓由事件驱动 OIDC + 1 个统一巡检 timer 兜底；每仓锁/状态/熔断物理隔离，新增第 N 仓零 nginx 与端口改动 |
| D7 | 按仓 Owner 编配分级 | A. 全仓照搬 11 位 A–K<br>B. 非 AMBA 统一 2 位<br>C. 3 档分级（L3: 8–11 位 / L2: 4–5 位 / L1: 3 位），必含 Chief + 领域 + 质量/简洁性 | **采用 C** | 精准匹配模块复杂度与 LLM 5h/周额度成本，防小仓浪费额度与大仓盲点 |

---

## 3. 整体系统架构与信任边界拓扑

```mermaid
flowchart TD
    Root["root / sudo 人工审批"] -->|"人工合入 + ./apply.sh"| VM43["oahcom/vm43-ops（主机信任根，严禁自动合入）"]
    VM43 -->|"窄契约 svc-deploy / systemd / nginx"| Nginx["nginx :443 (so-mcp.oachom0831.xyz)"]

    Nginx -->|"/v1/provenance/verify"| PV["provenance-verifier.service (127.0.0.1:8793)\n多仓 OIDC 双 claim 校验"]
    Nginx -->|"/v1/owner-gate/trigger"| OGT["aimba-owner-gate-trigger.service (127.0.0.1:8794)\n独立多仓 OIDC 网关 + 有界 Worker 池"]

    VM43 -->|"run_from_main.sh 不可变快照"| ART["oahcom/aimba-release-train (控制面唯一发布列车)"]
    ART -->|"Template: turbo@<slug>"| Batch["daily_batch_ff 仓\n(AMBA, AiMemoryBrain)"]
    ART -->|"统一单 PR 巡检 timer\n+ 事件驱动 OIDC"| Single["single_pr_squash + Owner Gate 仓\n(ART, CSO, AMA, ASIP, 9router, MDK, OS)"]
    ART -->|"--ensure-locks-all"| WD["aimba-lock-watchdog.service\n遍历 list_watchdog_profiles()"]
    OGT -->|"独立只读 Token (零写权限)\npre_review_only=true"| VM43

    ART <-->|"SQLite 租约并发槽\n/var/lib/aimba-release-train/eval_slots.sqlite3"| Eval["Gemini Bridge (3394/3393) + so-mcp ChatGPT 回退"]
    PV -->|"只读 SQLite authorizer"| DB["/var/lib/so-mcp/work-items.sqlite3\n+ receipts.sqlite3"]
    ART -->|"HMAC v2 (含 repo 列)"| AttDB["/var/lib/aimba-release-train/owner-attestations/\nowner_approval_attestations.sqlite3"]
    Sync["repo-baselines-sync.timer"] -->|"每仓原子落盘"| BL["/var/lib/so-mcp/repo-baselines/<owner>/<repo>/baseline_digest.json"]
    Single -->|"可选 post_merge_deploy"| Deploy["sudo /usr/local/sbin/svc-deploy <service>\n忙态重启 cgroup 清零 + 周期产出断言"]
```

### 信任与隔离边界
1. **凭据层硬隔离**：`so-mcp` 仅持只读 PAT（`/etc/so-mcp/repo-baselines-sync.env`）；Owner HMAC 密钥（`/etc/aimba/owner-approval-hmac.key`）与 Ed25519 私钥（`/etc/aimba-owner-gate/signing.key`）严格 `0400/0600 root:root`，非 root 仅能通过 `aimba-pr-preflight-stamp` 白名单包装器调用；**发布列车主 `GH_TOKEN`/GitHub App 对 `oahcom/vm43-ops` 物理禁止授予 `contents:write`/`administration:write` 权限**，`vm43-ops` 只读预审必须使用独立最小权限 Token（仅 `contents:read` + `pull_requests:write` 评论），从凭据层守死 L0 单向信任链。
2. **状态隔离与租约回收边界**：每仓独占 `lock_file`、`<lock_file>.tx.json`、`status-<slug>.json`、`attempts-<slug>.json`、`integrated-conflict-<slug>.json`、`sync_repo_dir`（`/var/lib/aimba-release-train/sync-repos/<slug>`，消除多仓共用 `aimba-sync-repo` 并发 `set-url` 踩踏）、`pending_cleanup_dir`（`/var/lib/aimba-release-train/pending-cleanup/<slug>`，`CleanupWAL` 强写 `"repo"` 字段防崩溃 GC 跨仓误清）、`circuit_breaker_path`（存量 `oahcom/chatgpt-session-ops` 保留既有 URL 编码路径 `circuit-open-oahcom_2fchatgpt-session-ops.json` 保障升级窗口不断开既有熔断状态；新纳管带 `deploy_service` 的仓库使用 `circuit-open-<slug>.json`，全部由 Profile 显式声明）、`mirror-<slug>.git`（跨仓唯一性由 `load_all_repo_profiles()` 启动时 Fail-Closed 校验）；所有尝试占位与全局评审并发槽强制携带 `lease_expires_at` 租约时间戳，进程被 `SIGKILL` 强杀后由服务端自动回收，杜绝永久死锁；**OIDC `jti` 防重放表按服务 UID 与 systemd 沙箱物理分库**——`aimba-owner-gate-trigger.service`（`root` + `UMask=0077`）写 `/var/lib/aimba-release-train/oidc_jti_replay.sqlite3`，`provenance-verifier.service`（`User=so-mcp` + `ProtectSystem=strict`）通过 `StateDirectory=provenance-verifier` 独占写 `/var/lib/provenance-verifier/oidc_jti_replay.sqlite3`，严禁跨 UID 共用。
3. **代码、配置与防自削弱门禁边界**：目标仓的 `release-owners.json`、Owner 提示词、必需 CI 文件一律从 `origin/<default_branch>` 可信引用读取；目标仓调用的 Reusable Workflows 一律固定 40 位 commit SHA 且**严禁信任 caller `inputs` 传入的 `repo`/`pr`/`sha`**（全部从 `github.*` 上下文自取；术语对照：`claims["sha"]` 为 GitHub Actions `pull_request` 事件自动构造的临时合并提交 SHA 即 `github.sha`，而 `head.sha` 为 PR 源分支顶端提交 SHA 即 `github.event.pull_request.head.sha`，两者语义不同不可混比）；同时在控制面内置**不可绕过的共享受保护治理路径拦截器（`_governance_path_guard.py` / `protected_governance_paths`）**，**主拦截点覆盖全部自动合入/自动整合入口**——① `scripts/ci/_release_train_auto_merge.py`（`daily_batch_ff` PR → `release/YYYY-MM-DD` 自动 Squash 合入）、② `scripts/ci/release_train_selection.py`（挑选未合入开放 PR 自动整合进入日分支时）、③ `scripts/ci/release_train_single_pr.py`（`single_pr_squash` PR → `main` 自动 Squash 合入）——任何改动 `scripts/ci/config/release-owners.json`、`.ai/owners/**`、`scripts/ci/config/main-required-contexts.json`、`.github/workflows/**`（及 `aimba-release-train` 核心调度脚本）的 PR **一律禁止自动合入**，必须管理员人工 Approve + `CODEOWNERS` 硬锁；当管理员人工合入合法治理 PR 到 `release/YYYY-MM-DD` 后，`release/YYYY-MM-DD → main` 晋升阶段不得无条件阻塞该提交（纵深防御若校验受保护路径，须显式识别并放行具备经核验管理员人工 Approve 证据的提交，杜绝合法治理 PR 永锁 `main` 晋升）。

---

## 4. 核心配置 Schema 规范（Fail-Closed）

### 4.1 `RepoProfile` Schema v2（`scripts/ci/config/repo-profiles/<owner>__<repo>.json`）
- 兼容过渡：控制面同时支持 `schema_version: 1`（存量过渡）与 `schema_version: 2`（多仓标准）；禁止未知字段（`extra` 一律抛 `RepoProfileError`）；拒绝任何符号链接与相对路径。
- **关键变更**：
  1. 解除 `single_pr_squash` 与 `gemini_receipts` 的强绑定：`single_pr_squash` 允许选择 `review_gate.provider` 为 `"owner_gate_and_review_evidence"` 或 `"gemini_receipts"`，并允许 `require_linked_issue: true | false`。同时实施 **Fail-Closed 互斥约束**：当 `review_gate.provider == "owner_gate_and_review_evidence"` 时，强制要求 `clean_review_rounds == 0`、`reviews_per_round == 0`、`gemini_hmac_key_path is null`（与现网 `oahcom__AiMemoryBrainArchitecture.json:18-20` 保持一致，杜绝双模歧义），否则抛 `RepoProfileError`。
  2. 新增 `pre_review_only: bool`（默认 `false`）：当且仅当 `enabled: false` 且 `pre_review_only: true`（如 `oahcom/vm43-ops`）时，允许 OIDC 触发只读 Owner Gate 预审评论，严禁任何自动合入、解锁与看门狗操作。
  3. 新增 `owners_config_source`（`"target_origin_main"` | `"control_plane"`，多仓默认 `"target_origin_main"`）。
  4. 新增 `review_gate.non_blocking_baseline_noise: list[str]`（将 AMBA 专属噪音豁免从 `_owner_approval_stage.py` 移入 AMBA Profile，其他仓默认为空列表 `[]`）。
  5. 沿用并平铺扩展既有 `review_gate` 基线字段（向后兼容 `repo_profile.py:58` 既有的 `review_gate.baseline_mode`）：`review_gate.baseline_mode`（`"repo_baseline" | "aimba_digest"`）、`review_gate.baseline_digest_path`（绝对路径，沿用 `sync_repo_baselines.py:364` 既有两级目录 `/var/lib/so-mcp/repo-baselines/<owner>/<repo>/baseline_digest.json`）、`review_gate.baseline_max_age_seconds`（整数，有界 `[60, 86400]`）。
  6. 新增 `oidc_trigger`: `{ "enabled": bool, "caller_workflow_path": ".github/workflows/owner-gate-oidc-trigger.yml", "reusable_workflow_ref_prefix": "oahcom/aimba-release-train/.github/workflows/reusable-owner-gate-oidc.yml@" }`。
  7. 扩展 `state_isolation`：补齐 `integrated_conflict_state_file`、`git_mirror_path`、`sync_repo_dir`（`/var/lib/aimba-release-train/sync-repos/<slug>`）与 `pending_cleanup_dir`（`/var/lib/aimba-release-train/pending-cleanup/<slug>`）共 7 个隔离路径并全部纳入跨 Profile 唯一性防碰撞校验；`post_merge_deploy.circuit_breaker_path` 对存量 `chatgpt-session-ops` 保留原 `_2f` 路径以保障零迁移风险，新仓采用 `circuit-open-<slug>.json`。
  8. 新增 `governance_flags`: `{ "bilingual_sync_required": false, "require_eleven_questions": true, "auto_squash_merge": true }`（`require_eleven_questions` 对应 PR 正文 11 问合规检查，与控制面 Owner 12 问审阅契约分工独立；`pre_review_only: true` 时强制 `auto_squash_merge: false`，否则 Fail-Closed）。

```json
{
  "schema_version": 2,
  "repo": "oahcom/chatgpt-session-ops",
  "enabled": true,
  "pre_review_only": false,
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
    "bilingual_sync_required": false,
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

### 4.2 `release-owners.json` Schema v3（各目标仓 `origin/<default_branch>:scripts/ci/config/release-owners.json`）
- 向下兼容读取 v1/v2（AMBA 现有 v2 配置零中断）；新仓统一采用 `schema_version: 3`。
- **v3 校验硬规则（Fail-Closed）**：
  - `repo`（必填）：必须精确匹配当前执行的目标仓库 slug（防拷贝错仓）。
  - `chief_owner`（必填）：必须在 `owners` 中存在且该条目 `is_chief_owner === true`，且全表有且仅有 1 个 `is_chief_owner === true`。
  - `owners`：总数必须在 `[2, 16]`（至少 1 名 Chief + 1 名 Stage 1 Owner）；**不再强制要求字母 `"J"` 或 `"K"`**。
  - **Owner ID 严格词法**：每个 key 必须匹配 `^[A-Z][A-Z0-9_]{0,15}$` 且禁止保留词 `{"ALL", "NONE", "AUTO", "UNKNOWN", "BATCH_BLOCK"}`（防提示词注入与裁决块字段歧义）。
  - `global_contract_source`：`"control_plane"`（默认，复用控制面通用契约 `14-ai-development/prompts/global/session-contract-multi-repo-v1.zh-CN.md`）或 `"target_repo"`。
  - 每个 Owner 条目必须包含非空 `role` 与合法相对路径 `prompt_path`（禁止 `..`/绝对路径/符号链接，且在目标仓 `origin/<default_branch>` 中真实存在）。

---

## 5. 控制面模块重构地图（`oahcom/aimba-release-train`）

严守单文件 `< 1,000` 行、`#353` 反过度工程原则与现网 `scripts/ci/config/complexity-budget.json` 棘轮（实测 `test_release_train_cc_split.py:222-294` 当前基线：`prod_file_count = 79/79` 零文件余量、`prod_total_sloc = 42643/42690` 仅 47 行余量、`owner_verdict.py = 1737/1737` 与 `owner_gate_state.py = 1573/1573` 均为零行余量，且 `.rglob("*.py")` 扫描 `scripts/ci/` 全子目录）：
- **预算与棘轮治理策略**：① 目标仓通用 CI 脚本放入独立顶层目录 **`scripts/reusable/`**（不挤占 `scripts/ci/` 控制面配额，另挂 `< 1,000` 行与 CC `<= 25` 静态护栏）；② 零余量老文件（`owner_verdict.py <= 1737`、`owner_gate_state.py <= 1573`）只允许平齐或缩减，新增多仓逻辑一律沉入新子模块；③ Phase 1A–1D 同步清理死代码与历史冗余（删 `release_train_pr_gate.py:201-202` 无限递归死函数、移出 `_owner_approval_stage.py` 硬编码 AMBA 噪音、收敛 3 处重复 Track B env 测试、重命名 0 用例的 `test_git_gh_helpers_support.py`）对冲 SLOC，必要时在里程碑 PR 显式评审更新 `complexity-budget.json` 总额，但单文件 `< 1,000` 行、`max_function_cc <= 25`、`max_function_depth <= 5` 绝不放松；④ 协同在途 PR `#491`（`release_train_preflight.py` 扩至 ~908 行）与 `#493`（`repo_profile.py` 扩至 ~909 行并新增 `main_sync_compliance`），将 v2 校验与 `repo_baseline` 摘要解析沉入 `_repo_profile_v2.py`。

| 模块 / 新增子模块 | 改造内容与关键契约 |
| :--- | :--- |
| `repo_profile.py` + 新增 `_repo_profile_v2.py` | 拆出 v2 字段校验、`repo_baseline` 校验与跨仓 7 类 `state_isolation` 路径/熔断唯一性校验（保持 `repo_profile.py` 与 `release_train_preflight.py` 均严格 `< 1,000` 行并完整兼容 `#493` `main_sync_compliance`）；解除 `single_pr_squash` 禁 `owner_gate_and_review_evidence`；维持 `FORBIDDEN_AUTO_MERGE_REPOS` 不可配置化红线并支持 `pre_review_only`。 |
| `owner_scope_roster.py` & `pr_preflight_cli.py` & `_pr_owner_gate_dispatch.py` | 支持 `schema_version == 3`（不强求 `J`/`K`、严格校验 Owner ID 正则与 `repo` 匹配）；`build_stage1_prior_approvals_block` 动态列出本仓 Stage 1 Owner 集合；`pr_preflight_cli.py:398,872` 非 AMBA 仓禁止默认读控制面 `DEFAULT_CONFIG_PATH`；`_pr_owner_gate_dispatch.py:532` 将硬编码 `origin/main^{commit}` 改为 `origin/<profile.default_branch>^{commit}`。 |
| `_owner_approval_hmac.py` | **升级 HMAC v2 域分离 + 建新表重建唯一键**：`owner_approval_attestations.sqlite3` 采用建新表迁移（禁止裸 `ALTER TABLE ADD COLUMN` 遗留旧主键冲突），将 `repo` 纳入复合唯一索引并新增 `hmac_version` 列，显式回填历史 AMBA 行的 `repo='oahcom/aimemorybrainarchitecture'` 与 `hmac_version=1`（v1 仅限 AMBA 历史截止时间前只读）；新写入强制 `hmac_version=2` + 非空 `norm_repo` 纳入签名载荷；开启 `WAL + busy_timeout=15000 + BEGIN IMMEDIATE`；`_OWNER_ID_RE` 放宽为 `^[A-Z][A-Z0-9_]{0,15}$`。 |
| `owner_verdict.py` & `owner_gate_state.py` & `_owner_approval_stage.py` & `release_train_receipt_ledger.py` | 统一使用 `^[A-Z][A-Z0-9_]{0,15}$` Owner ID 识别（新增逻辑沉入子模块确保 `owner_verdict.py <= 1737`、`owner_gate_state.py <= 1573`）；`owner_gate_state.py:253-265`（`is_eligible_release_pr`）按 `profile.merge_strategy.target_branch_pattern` 解耦（`daily_batch_ff` 保持 `^release/\d{4}-\d{2}-\d{2}$`，`single_pr_squash`/`pre_review_only` 放行 `^<default_branch>$`）；`_owner_approval_stage.py:211,230` AMBA 噪音外置至 `profile.review_gate.non_blocking_baseline_noise`；`verify_owner_session_in_sqlite` 与 `_owner_gate_receipt_reuse.py` 强制传递并比对非空 `repo`；所有尝试占位强制写入 `lease_expires_at` 租约。 |
| `release_train_single_pr.py` + `_release_train_auto_merge.py` + 新增 `_single_pr_owner_gate.py` + 共享 `_governance_path_guard.py` | **主拦截边界双模式闭环**：将共享 `_governance_path_guard.py`（`protected_governance_paths` 受保护治理路径拦截，命中即拒自动合入，需管理员人工 Approve）同步挂载在 `_release_train_auto_merge.py:apply_auto_squash_merge_for_action`（`pr_owner_gate.py:537` 调用的 `daily_batch_ff` PR → `release/YYYY-MM-DD` 自动 Squash 合入）与 `release_train_single_pr.py`（`single_pr_squash` PR → `main` 自动 Squash 合入）；并在 `single_pr_squash` 串联：① `_governance_path_guard.py` 拦截 → ② `AIMBA_REVIEW_EVIDENCE` V2 验签 → ③ 调用 `pr_owner_gate` 执行本仓定制 Owner Stage 1→2 盲审与 Ed25519 回执验证 → ④ 必过 CI 校验 → ⑤ 原子解锁 Squash 合入并重锁 `main` → ⑥ 可选 `svc-deploy` + 熔断保护。 |
| `release_train_locking.py` & `release_train_selection.py` & `release_train_stages.py` & `_release_train_promotion_split_helpers.py` | **根治全库 9 处 `load_required_checks()` 调用点与内部 AMBA 回退**：重构 `load_required_checks` 接收 `profile` + `repo_root` 覆盖全部 9 处非测试调用点（4 处无参：`release_train_locking.py:210,415`、`release_train_stages.py:74,145`；5 处带 `repo_root`：`_release_train_auto_merge.py:759`、`_release_train_turbo_helpers.py:656`、`release_train_main_sync.py:884`、`release_train_preflight.py:303`、`release_train_stages.py:222`），`inline_checks` 直接返回 profile 列表（不触发 `release_train_common.py:571-588` 抛 `RuntimeError`），`repo_origin_main_file` 严格按 `origin/<profile.default_branch>:<file_path>` Fail-Closed 读取并移除 `release_train_selection.py:92,96` 非 AMBA 静默回退；**`CleanupWAL` 按仓隔离**：`_release_train_promotion_split_helpers.py:223-238,321-330,502-559` 强制写入 `"repo"` 字段并按仓落盘 `profile.state_isolation.pending_cleanup_dir`，`prune_orphaned_worktrees_and_tmp` 严格按 `data["repo"] == repo` 过滤（缺 `"repo"` 旧根路径 WAL 仅限 AMBA 兼容收割）；在 `release_train_selection.py` 挑选未合入开放 PR 时接入 `_governance_path_guard.py` 且放行已获管理员人工 Approve 的日分支晋升；新增 `--ensure-locks-all` 与 `--run-all-single-pr`。 |
| `chatgpt_eval_dispatch.py` & `release_train_turbo.py` & `release_train_preflight.py` + 新增 `_eval_concurrency_pool.py` | 支持 `baseline_mode == "repo_baseline"` 读取 `/var/lib/so-mcp/repo-baselines/<owner>/<repo>/baseline_digest.json`（校验 `head_sha`、`repo`、`baseline_sha256`、`mtime <= max_age`）；**使用 SQLite 租约槽位表 `/var/lib/aimba-release-train/eval_slots.sqlite3`**（`WAL + busy_timeout=15000 + BEGIN IMMEDIATE`，支持 FIFO 公平、`lease_expires_at` 崩溃自动回收与滚动升级动态读取 `AIMBA_GLOBAL_EVAL_MAX_CONCURRENCY`，替代易发生 FD 继承泄漏的裸 `flock` 槽位文件；所有剩余 `flock` 文件描述符强制 `O_CLOEXEC` + `close_fds=True`）。 |
| `owner_gate_http_trigger.py` & `release_train_pr_gate.py` | **多仓独立 OIDC 触发网关端到端分流**：加载 `repo-profiles/*.json` 构建路由表；新增 `if __name__ == "__main__"` 独立 CLI 入口并输出 `[aimba-health-v1]` `state=ready` 心跳；按请求 `repo` 动态解析 `profile.state_isolation.attempt_state_file` 与 `sync_repo_dir`（彻底取消全局单一 `self.attempt_state_path` 与共用 `aimba-sync-repo` `set-url` 踩踏）；分流控制流为 `OIDC 强校验 -> 查 profile（要求 enabled 或 pre_review_only）-> 按 target_branch_pattern 校验 is_eligible_release_pr -> pre_review_only 用独立只读 Token 仅发预审评论禁自动合入`；OIDC 彻底移除 `pull_request` 直连仓内回退，强制 pinned 40 位 SHA `job_workflow_ref`、`claims["workflow_ref"]` + `claims["ref"]` 提取交叉校验 `token_pr`、独立 `aud`、区分 `claims["sha"] == payload.github_sha` 与 GitHub API PR `head.sha`、落盘 `/var/lib/aimba-release-train/oidc_jti_replay.sqlite3`；接入 `ShutdownSignalGuard`（复用 `AIMBA_OWNER_GATE_HTTP_STOP_GRACE_SECONDS`）+ systemd `KillMode=control-group`。**同步改造 `release_train_pr_gate.py`**：① L254-276 POST `/v1/provenance/verify` 补发 `repo` 与 `github_sha`；② L175-190 移除过时 `GEMINI_REMOTE_VERIFIER_UNSUPPORTED` 硬拒并与服务端 Gemini 验签对齐；③ **删除 L201-202 无条件无限自递归死函数 `_attach_supersedes_and_body_sha`**（commit `e227356c` / PR `#414`）。 |
| 跨仓可复用 CI 套件（顶层 `scripts/reusable/` + `.github/workflows/reusable-*.yml`） | 从 AMBA 抽取 6 个通用门禁脚本去硬编码后放入顶层 `scripts/reusable/`（不占 `scripts/ci/` 控制面配额），封装 3 个固定 40 位 SHA 调用的 Reusable Workflows：`reusable-pr-release-gate.yml`、`reusable-owner-gate-oidc.yml`、`reusable-baseline-digest.yml`（**严禁信任 caller `inputs` 传入的 `repo`/`pr`/`sha`**，全部从 `github.*` 上下文自取；`reusable-owner-gate-oidc.yml` 同时上报 `github_sha` 与 `head_sha`）。 |

---

## 6. 宿主机运行面与基线同步设计（`oahcom/vm43-ops` + `oahcom/chatgpt-session-ops`）

1. **`opt/provenance-verifier/` 多仓化**（协同 `vm43-ops#124`）：
   - `config.py` 新增 `PROVENANCE_ALLOWED_REPOSITORIES_FILE`（JSON 映射 `repo -> {allowed_caller_workflow_refs, allowed_job_workflow_prefixes}`，向后兼容旧 `PROVENANCE_ALLOWED_REPOSITORY`）。
   - `server.py:210` 将 `verify_token(...)` 返回的 `claims` 透传至 `verify_provenance(payload, config, claims=claims)`（替换 `provenance.py:891,906,966,981` 的单仓 `config.allowed_repository`）；`oidc.py` 强制校验 `claims["repository"] == payload.repo`、`claims["repository_owner"] == "oahcom"`、独立 `aud`（与 `8794` 隔离）、`workflow_ref` + 固定 40 位 SHA `job_workflow_ref`、`claims["sha"] == payload.github_sha`（与 PR `head.sha` 语义分离）；`systemd/provenance-verifier.service`（现网 `User=so-mcp`、`Group=so-mcp`、`ProtectSystem=strict`）新增 `StateDirectory=provenance-verifier`，**独占落盘 `/var/lib/provenance-verifier/oidc_jti_replay.sqlite3`**（`WAL + busy_timeout=15000 + BEGIN IMMEDIATE` 按 `exp` 清理），严禁跨 UID 读写 `root` 属主的 `/var/lib/aimba-release-train/`，也不污染 `/var/lib/so-mcp/` 守住 L0 红线 5。
   - **零中断升级顺序**：先合入并发布客户端 `release_train_pr_gate.py`（开始随请求补发 `repo` + `github_sha`，旧服务端忽略多余字段），再部署多仓 `provenance-verifier` 启用严格交叉校验，杜绝现网 PR Gate 403 断流。
2. **精简 Systemd 单元与网络拓扑（从 23+ 压缩至 5 组核心单元，严守 `#353` 反过度工程）**：
   - `opt/aimba-release-train/run_from_main.sh:60-66` 的 `ENTRYPOINT` 白名单显式新增 `owner_gate_http_trigger.py`（现网仅放行 `release_train.py|release_train_turbo.py`）。
   - 新增独立常驻服务 `systemd/aimba-owner-gate-trigger.service`（监听 `127.0.0.1:8794`，`User=root`、`UMask=0077`、`ProtectSystem=strict`、`KillMode=control-group`、`TimeoutStopSec=60`、`ReadWritePaths=/var/lib/aimba-release-train /var/lib/so-mcp`，对齐现网 `aimba-release-train-turbo.service:14,19,27`，独占落盘 `/var/lib/aimba-release-train/oidc_jti_replay.sqlite3`）；`etc/nginx/conf.d/so-mcp-domain.conf` 维持 `/v1/owner-gate/trigger` 与 `/v1/provenance/verify` 唯一入口零改动。
   - **仅 2 个 `daily_batch_ff` 大仓**使用模板单元 `systemd/aimba-release-train-turbo@.service`（AMBA、`AiMemoryBrain`）。
   - **7 个 `single_pr_squash` 业务仓裁掉独立常驻守护进程与 7 套独立 timer**，合并为 **1 套统一轻量对账定时单元** `systemd/aimba-release-train-single-pr.service` + `.timer`（执行 `run_from_main.sh --run-all-single-pr`，内部遍历 `list_enabled_profiles()` 中 `single_pr_squash` 仓并按仓持有独立 `lock_file`/状态/熔断文件，日常由 `aimba-owner-gate-trigger` 事件驱动即时触发，timer 仅作兜底对账）。
   - `systemd/aimba-lock-watchdog.service` 改为 `ExecStart=/opt/aimba-release-train/run_from_main.sh --ensure-locks-all`。
   - 同步更新 `ops-manifest.json`、`bin/svc-deploy` 白名单与 `lib/aimba_turbo_deploy_gate.py`（复用既有 `SVC_DEPLOY_TURBO_*` 3600s 门禁服务 `turbo@*.service`，并新增独立 HTTP 守护进程门禁档位服务 `aimba-owner-gate-trigger.service`；仅等待当前部署目标单元自身心跳/周期产出，不抢占 LLM 槽位防级联超时）。
3. **`bin/aimba-pr-preflight-stamp` 多仓白名单**：
   - `ALLOWED_REPOS` 扩展为受管活跃仓字典，按仓隔离 `sync-repo` 目录、`attempts-<slug>.json` 与 `<owner>/<repo>/baseline_digest.json`，保持 `0400 root:root` 密钥隔离与防 symlink 校验。
4. **多仓基线同步（`chatgpt-session-ops:scripts/sync_repo_baselines.py` + `vm43-ops:etc/so-mcp/repo-baselines.json`）**：
   - 补录 `oahcom/opencode-supervisor`；**沿用 `sync_repo_baselines.py:362-378` `_safe_repo_dest` 既有的两级目录规范**，原子写入 `/var/lib/so-mcp/repo-baselines/<owner>/<repo>/baseline_digest.json`（与 `baseline_prefix.py` 共享目录零分裂，含 `repo`、`default_branch`、`head_sha`、`baseline_sha256`、`synced_at_utc`、`baseline_prompt`）；
   - **SSRF 白名单最小扩展（`sync_repo_baselines.py:50-51,116`）**：维持 HTTPS-only、`_NoRedirectHandler`（零 3xx 跳转）、禁 userinfo、禁自定义端口，仅新增固定主机 `api.github.com` 专供只读查询 `default_branch` 40 位 `head_sha`，严守 `so-mcp` 零业务控制面表红线。

### 6.1 全部运行参数环境变量清单（严格有界、Fail-Closed、复用既有命名）

| 环境变量 | 适用组件 | 默认值 | 合法范围（越界/非法立即 Fail-Closed） | 作用 |
| :--- | :--- | :---: | :---: | :--- |
| `AIMBA_GLOBAL_EVAL_MAX_CONCURRENCY` | 控制面全局 | `3` | 整数 `[1, 8]` | 跨仓共享 Gemini/ChatGPT 评审 SQLite 租约并发槽位表（`/var/lib/aimba-release-train/eval_slots.sqlite3`）上限 |
| `AIMBA_EVAL_SLOT_WAIT_TIMEOUT_SECONDS` | 控制面全局 | `180` | 整数 `[10, 1800]` | 获取全局评审并发槽的最大等待秒数 |
| `AIMBA_OWNER_GATE_HTTP_STOP_GRACE_SECONDS` | `owner-gate-trigger`（复用 `_release_train_turbo_lifecycle.py:38` 既有变量） | `25.0` | 浮点 `[1.0, 120.0]` | OIDC 网关收到 `SIGTERM` 后的在途 worker 排空宽限 |
| `AIMBA_OWNER_GATE_HTTP_MAX_WORKERS` | `owner-gate-trigger` | `4` | 整数 `[1, 16]` | OIDC 网关本地工作线程数 |
| `AIMBA_OWNER_GATE_HTTP_MAX_QUEUE` | `owner-gate-trigger` | `64` | 整数 `[4, 256]` | OIDC 网关内存队列上限（满返回 `429`） |
| `AIMBA_OWNER_GATE_MAX_PRS_PER_CYCLE` | 列车/单 PR 模式 | `2`（高吞吐仓 `10`） | 整数 `[1, 50]` | 单周期最多处理的候选 PR 数 |
| `AIMBA_BASELINE_MAX_AGE_SECONDS` | `eval_dispatch` / `turbo` | `3600` | 整数 `[60, 86400]` | 基线摘要最大新鲜度（超龄 Fail-Closed） |
| `AIMBA_CHILD_TERMINATE_GRACE_SECONDS` | `signal_guard` | `3` | 浮点 `[0.5, 30.0]` | 同 UID 子进程组（`PGID`）`SIGTERM` 到 `SIGKILL` 升级宽限（跨 UID / `setsid()` 生产常驻树由 systemd `KillMode=control-group` 兜底） |
| `SVC_DEPLOY_TURBO_TELEMETRY_WAIT_SECONDS` | `vm43-ops:svc-deploy`（复用 `aimba_turbo_deploy_gate.py:8-24` 既有白名单） | `3600` | 整数 `[1, 14400]` | `turbo@*.service` 重启后等待真实 `[aimba-health-v1]` `cycle_ok` 周期日志上限（保留 PR `#199` 3600s 实机经验；配合既有 `SVC_DEPLOY_TURBO_STABLE_SECONDS=30 [1,300]`、`SVC_DEPLOY_TURBO_STARTUP_POLL_ATTEMPTS=15 [1,120]`、`SVC_DEPLOY_TURBO_REQUIRE_CYCLE_END=true`、`SVC_DEPLOY_TURBO_REQUIRE_BUSY_RESTART=true`） |
| `SVC_DEPLOY_HTTP_TRIGGER_READY_WAIT_SECONDS` | `vm43-ops:svc-deploy`（新增独立 HTTP 守护进程档位） | `60` | 整数 `[10, 300]` | `aimba-owner-gate-trigger.service` 重启后等待旧 cgroup PID 清零 + `[aimba-health-v1]` `state=ready` + `127.0.0.1:8794/healthz` 返回 `200` 上限 |

---

## 7. 反挤牙膏对抗自检（5 维失效边界与内建防护 + 剩余盲区）

| 挑刺维度 | 典型失效/攻击场景 | 第一版内建防护机制 |
| :--- | :--- | :--- |
| **1. 忙态重启** | `aimba-owner-gate-trigger` 或 `turbo@<slug>` 正在派发 LLM 审阅或执行 `gh pr merge` 时被 `svc-deploy` 重启，或因 `TimeoutStopSec` 被 `SIGKILL` 强杀导致未落账尝试永久锁死 | OIDC 网关与 Turbo 统一挂接 `ShutdownSignalGuard`（收 `SIGTERM` 停接新请求返回 `503`、有界排空）；**所有尝试占位与并发槽强制带 `lease_expires_at` 租约**，即使遭遇 `SIGKILL` 未执行回滚也能在重启/超时后自动回收；Phase 2 检查点 `<lock>.tx.json` 按仓物理隔离，重启后优先无条件恢复重锁 `main`；`svc-deploy` 仅对当前部署单元断言 cgroup 旧进程清零 + 心跳/周期产出（不抢占 LLM 槽位防级联超时）。 |
| **2. 并发争用** | (a) 10 仓共享 `owner_approval_attestations.sqlite3` 且仅 `ALTER TABLE` 未改主键导致同 PR/SHA 碰撞覆盖或跨仓重放；(b) 10 仓打满 Gemini Bridge / SQLite 写锁，裸 `flock` 槽位存在 FD 继承泄漏与滚动升级 `N` 漂移；(c) 多仓并发 `run_from_main.sh` 覆盖缓存，或共享 `aimba-sync-repo` 并发 `git remote set-url` 踩踏，或共享 `pending-cleanup/` 且 `CleanupWAL` 缺 `repo` 致崩溃 GC 跨仓误清 | (a) **建新表迁移重建含 `repo` 的复合唯一键 + `hmac_version` 列 + HMAC v2 域分离**（v1 仅限 AMBA 历史截止时间前只读）；(b) 用 `/var/lib/aimba-release-train/eval_slots.sqlite3`（`WAL + busy_timeout=15000 + BEGIN IMMEDIATE` + `lease_expires_at` + FIFO）替代裸 `flock` 槽位文件，并强制其余 `flock` FD 设 `O_CLOEXEC` + `close_fds=True`；(c) `run_from_main.sh` 持 `main-scripts.lock` 串行拉取后物化为只读不可变 SHA 快照；每仓隔离 `sync_repo_dir`、`attempt_state_file` 与 `pending_cleanup_dir`，且 `CleanupWAL` 强写 `"repo"` 字段并按 `repo` 过滤收割。 |
| **3. 信号与孙进程** | 4 层跨 UID 进程树（`run_from_main.sh` → `turbo`/`trigger` → `chatgpt_eval_dispatch` 降权 `so-mcp` → `git`/`gh` 孙进程）在非 root 下发 `-pgid` 返回 `EPERM`，或子进程调用 `setsid()` 脱离 pgid 残留孤儿 | **禁止依赖非 root 用户态 `-pgid` 跨 UID 杀树**：主进程由 systemd 以 `KillMode=control-group` + 有界 `TimeoutStopSec` 内核原子清零整个 cgroup（必要时单次评估走独立 transient scope `cgroup.kill`），同 UID 子进程仍用 `run_cancellable_subprocess` + `close_fds=True` 规范收割。 |
| **4. 被绕过攻击** | (a) `pull_request` 允许直连仓内 workflow 时，PR 作者可篡改自身 workflow 伪造 OIDC 请求；(b) 缺失 `aud`/`sha`/`jti` 导致 8793/8794 跨端或旧 commit Token 重放，或纯内存 `jti` 在重启瞬间失效，或跨 UID 共享 `jti` 触发 `EROFS/EACCES`；(c) PR 修改 `release-owners.json` 或 `required_ci` 自削弱门禁（含 `daily_batch_ff` PR→`release/*` 自动合入与 `single_pr_squash`），或合法治理 PR 人工合入后锁死 `release/*→main` 晋升；(d) 仅靠 `pre_review_only` 软开关防护 `vm43-ops`；(e) 自定义 Owner ID 注入提示词/裁决块 | (a)(b) **彻底移除 `pull_request` 直连仓内 workflow 回退**，强制 `job_workflow_ref` 精确匹配 pinned 40 位 SHA Reusable Workflow（且内部禁信 caller `inputs`，100% 从 `github.*` 自取），从 `claims["workflow_ref"]`/`claims["ref"]` 提取并交叉校验 `token_pr`，8793/8794 分配独立 `aud`，区分校验 `claims["sha"] == payload.github_sha`（merge SHA）与权威 GitHub API PR `head.sha`，`jti` 防重放按 UID 物理分库落盘 SQLite（8794 `root` 用 `/var/lib/aimba-release-train/oidc_jti_replay.sqlite3`，8793 `so-mcp` 用 `StateDirectory=provenance-verifier` `/var/lib/provenance-verifier/oidc_jti_replay.sqlite3`）防重启重放且无跨 UID 权限冲突；(c) **共享 `_governance_path_guard.py`（`protected_governance_paths`）拦截器**以全部自动合入/整合边界（`_release_train_auto_merge.py` + `release_train_selection.py` 选批 + `release_train_single_pr.py`）为主拦截点，禁止自动合入改动 `release-owners.json`/`.ai/owners/**`/`main-required-contexts.json`/`.github/workflows/**` 的 PR，同时允许已获经核验管理员人工 Approve 并合入日分支的合法治理提交正常晋升 `main`；(d) **凭据层硬隔离**——列车主 Token 对 `vm43-ops` 物理零写权限；(e) Owner ID 严格 `^[A-Z][A-Z0-9_]{0,15}$` 且禁保留词。 |
| **5. 控制面自举死锁** | `oahcom/aimba-release-train` 开启自身 `enabled: true` 后，某次合入破坏核心启动链路导致无法借列车修复 | 改动 `scripts/ci/release_train*.py`、`repo_profile.py` 等核心引擎的 PR 命中 `protected_governance_paths` 禁止无人值守自动合入；合入前必过 `ci-contract-check` + 全量 pytest；`run_from_main.sh` 保留最近 6 个不可变历史快照并固化人工切回历史快照的逃生 SOP。 |

### 7.1 直说剩余盲区（必须显式跟踪，不可静默忽略）
1. **GitHub Admin Token 权限盲区**：本机当前 `oahcom0831-design` Token 无 `oahcom/*` 仓库 Admin 权限，既无法读取现有各仓分支保护实际配置，也无法访问私有仓 `oahcom/rmc-sandbox-connector`；落地批量分支保护与核验 `rmc-sandbox-connector` 必须由 `oahcom` 主账号授权最小权限 Token 执行。
2. **10 仓并发实机资源与 LLM 额度曲线盲区**：当前尚未在 `vm-43-ubuntu` 实测 10 仓并行下的内存峰值与 Gemini/ChatGPT 5h/周额度消耗速率；必须采用“4 样板仓（2 `daily_batch_ff` + 2 `single_pr_squash`）→ 分批 2–3 仓”灰度放量，并依据实测调整 `AIMBA_GLOBAL_EVAL_MAX_CONCURRENCY`。
3. **目标仓历史在途 PR 与多分支漂移**：`chatgpt-session-ops`（实测 4 个在途 PR：`#710`/`#709`/`#702`/`#529`）、`auto-swicth-ip`（`main` vs `stable/20261130` vs `vm43/specialized-asip-20261201`）、`9router`（`main` vs `master-oa`/`stable/20261130`）存在历史分支与在途 PR 债，需在单仓纳管前单独清理收敛。
4. **Reusable Workflow 跨仓 OIDC JWT 实测抓包**：GitHub Actions 在公开/私有仓 `pull_request` 事件下调用外部公开仓 Reusable Workflow 时，`workflow_ref` 与 `job_workflow_ref` 的精确运行时值必须在阶段 2 首个样板仓用真实 GitHub Actions Run 抓包实证一次，不得仅靠本地单测 mock JWT 宣称闭环。

---

## 8. 强制自动化门禁契约（CI 必跑单测 + 部署后自动断言）

### 8.1 CI 必跑单测规范（禁纯 mock，不通过禁止合入）
1. **同 UID 真实子进程/孙进程树 `SIGTERM` 回收与 SQLite 租约槽位释放单测**：真实 `subprocess.Popen` 启动 `owner_gate_http_trigger` / 多仓调度进程并派生同 UID 睡眠孙进程，发送真实 `SIGTERM`，断言主进程与全部同 UID 孙进程（`PGID`）在宽限内彻底退出、无僵尸进程、尝试状态占位与 SQLite 租约并发槽（`eval_slots.sqlite3`）完整释放（注：生产跨 UID 降权或 `setsid()` 进程树不依赖非 root `-pgid`，统一由 systemd `KillMode=control-group` 内核原子清零并由 §8.2 `svc-deploy` cgroup PID 归零断言验收）。
2. **忙态中断重启续跑单测**：在持锁/处理中注入 `SIGTERM` 后重启新进程，断言 Phase 2 检查点恢复或尝试状态幂等续跑成功且无重复派发。
3. **多仓并发 `run_from_main.sh` 快照隔离单测**：并发起 4 个真实子进程同时同步并执行不同 `--repo`，断言快照目录完整无损坏、锁文件零串扰。
4. **跨仓安全负例与多仓分流单测**：① 同 `release_sha` 不同 `repo` 的 HMAC v2 跨仓重放必须被拒；② OIDC Token `repository != payload.repo`、`workflow_ref`/`ref` 与 `payload.pr_number` 不一致、非固定 40 位 SHA 的 `job_workflow_ref`、`claims["sha"] != payload.github_sha` 或 SQLite `jti` 重放（含跨重启，覆盖 8794 `/var/lib/aimba-release-train/oidc_jti_replay.sqlite3` 与 8793 `/var/lib/provenance-verifier/oidc_jti_replay.sqlite3`）必须返回 `403 OIDC_CLAIM_MISMATCH` / `OIDC_TOKEN_REPLAYED`；③ `load_required_checks` 在全库 9 处调用点（含 `inline_checks` 与缺失 `repo_origin_main_file`）必须按 `profile` 精确返回或 Fail-Closed，禁止回退到 AMBA 本地配置；④ `oahcom/vm43-ops` 开启 `enabled: true` 或 `watchdog_enabled: true` 或 `auto_squash_merge: true` 必须全部被拒；⑤ `_release_train_auto_merge.py`、`release_train_selection.py`（未合入 PR 选批）与 `release_train_single_pr.py` 均必须拒绝自动合入改动 `protected_governance_paths` 的 PR，同时正向断言具备管理员人工 Approve 的日分支合法治理提交可正常晋升 `main`；⑥ `owner_gate_http_trigger.py` 对 `single_pr_squash` 与 `pre_review_only`（目标 `main`）必须通过 `is_eligible_release_pr` 路由至本仓 `attempt_state_file`/`sync_repo_dir`；⑦ 多仓并发 `CleanupWAL` 崩溃 GC 严禁跨仓误删。
5. **既有静态护栏持续生效**：SQLite 禁裸 `os.open/os.close` AST 护栏 + 生产单文件 `< 1,000` 行与 `complexity-budget.json` 棘轮护栏 + `ci-contract-check`。

### 8.2 发布脚本自动断言规范（写入 `vm43-ops:bin/svc-deploy` 与 `lib/aimba_turbo_deploy_gate.py`，不通过直接非零退出）
按守护进程类型实施 **两档严格自动化断言**（复用既有 `SVC_DEPLOY_TURBO_*` 白名单，任一步失败直接非零退出阻断发布）：
- **档位 A（`aimba-release-train-turbo@*.service`，沿用 `lib/aimba_turbo_deploy_gate.py:8-24,590-620` 既有契约）**：
  1. 记录重启前 `MainPID` 与 cgroup 进程集，校验 `SVC_DEPLOY_TURBO_REQUIRE_BUSY_RESTART=true`（非 failed 恢复态须忙态重启）；
  2. 重启后确认旧 `MainPID` 及旧 cgroup 全部历史 PID（含孙进程）彻底清零；
  3. 稳定观察窗（`SVC_DEPLOY_TURBO_STABLE_SECONDS=30`）内断言新 `MainPID` 未漂移、`ActiveState == active`、`SubState == running`、`NRestarts == 0`、`journalctl -p 0..4` 零崩溃/OOM/`Traceback`；
  4. 在 `SVC_DEPLOY_TURBO_TELEMETRY_WAIT_SECONDS`（默认 **`3600`**、`[1, 14400]`，保留 PR `#199` 实机上限）内观察到新 `InvocationID` 产出的真实 `[aimba-health-v1]` `cycle_ok`（匹配 `expected_scripts_sha`），并复检 post-`cycle_ok` cgroup 零孤儿。
- **档位 B（`aimba-owner-gate-trigger.service`，独立常驻 HTTP OIDC 网关专用档位）**：
  1. 记录重启前 `MainPID` 与 cgroup 进程集（不误套 `pre_restart_proc_count > 1` 或 `cycle_ok`）；
  2. 重启后在 `SVC_DEPLOY_HTTP_TRIGGER_READY_WAIT_SECONDS`（默认 `60`、`[10, 300]`）内确认旧 `MainPID` 及旧 cgroup 全部历史 PID 彻底清零；
  3. 稳定观察窗内断言 `ActiveState == active`、`SubState == running`、`NRestarts == 0`、`PRIORITY <= 4` 零崩溃/OOM/`Traceback`；
  4. 观察到新 `InvocationID` 产出的 `[aimba-health-v1]` `state=ready`（携带匹配 `expected_scripts_sha`）且本地 `GET http://127.0.0.1:8794/healthz` 返回 HTTP `200`。未满足上述门槛严禁报完成。

---

## 9. 10 个核心活跃仓 + 2 个观察仓适配规格书

| # | 仓库 | 档位 / Owner 编配 | 合并模式 | 仓内路径路由骨架 | CI 补齐与前置动作 |
| :-: | :--- | :--- | :--- | :--- | :--- |
| 1 | `oahcom/AiMemoryBrainArchitecture` | L3 / 11 位（A–K） | `daily_batch_ff` | 沿用现有 14 层文档 + J/K 路由 | Profile 升 v2，迁回 AMBA 噪音豁免列表 |
| 2 | `oahcom/aimba-release-train` | L2 / 4 位（`A` Chief、`B` 列车状态机/重放、`I` 安全/验签/OIDC、`K` 测试质量与简洁性） | `single_pr_squash` + Owner Gate | `scripts/ci/release_train*.py` → `B`；`*_hmac*`/`*_sig*`/`*http_trigger*`/`*evidence*` → `I`；`test_*`/`.github/` + 代码扩展名 → `K` | 已有 `pytest` CI；补 4 套提示词 + 自举逃生舱验证 |
| 3 | `oahcom/chatgpt-session-ops` | L2 / 5 位（`A` Chief、`B` MCP/会话生命周期、`C` 事件流/MA 适配、`I` 鉴权/SSRF/SQLite 安全、`K` CI/部署单元与简洁性） | `single_pr_squash` + Owner Gate + `so-mcp` 部署熔断 | `src/session_ops/mcp_server*`/`direct_client*` → `B`；`event_*`/`memory_adapter*`/`work_items*` → `C`；`mcp_auth*`/`network_security*`/`sqlite_security*`/`hardening/` → `I`；`deploy/`/`tests/`/`.github/` → `K` | 已有 9 项强 CI；升级 Profile + 消化 4 个在途 PR（`#710`/`#709`/`#702`/`#529`） |
| 4 | `oahcom/AiMemoryBrain` | L3 / 11 位（A–K，Rust 实现仓特化） | `daily_batch_ff` | 直接复用 AMBA 14 crate ↔ B–I 映射 + `scripts/`/`tests/`/`.github/` → `J` + 横切 `K` | 已有 8 wf；改写面向 Rust 与 `spec-lock` 的提示词 + 开每日 `release/*` |
| 5 | `oahcom/ai-memory-adapter` | L2 / 4 位（`A` Chief、`B` adapter/storage/context、`C` loop/scheduler、`I` authority/provenance/CI/简洁性） | `single_pr_squash` + Owner Gate | `src/adapter`/`storage`/`context` → `B`；`src/loop_*`/`scheduler/` → `C`；`src/authority`/`provenance.rs`/`.github/` → `I` | 已有 6 wf；固化必过上下文 + 开分支保护 |
| 6 | `oahcom/vm43-ops`（私有） | L2 / 4 位（`A` Chief、`B` systemd/svc-deploy、`I` sudoers/provenance/nginx 安全、`K` 测试与简洁性） | **仅只读预审（`pre_review_only: true`，严禁自动合入）** | `systemd/`/`bin/svc-*`/`opt/aimba-release-train/` → `B`；`sudoers.d/`/`opt/provenance-verifier/`/`etc/nginx/` → `I`；`tests/`/`.github/` → `K` | 已有 2 强 CI；补 4 套安全提示词 + 私有仓 OIDC 联调 |
| 7 | `oahcom/auto-swicth-ip` | L2 / 4 位（`A` Chief、`B` `asip/` 调度状态机、`C` `deploy/` 编排、`K` 安全脱敏/测试与简洁性） | `single_pr_squash` + Owner Gate | `asip/` → `B`；`deploy/` → `C`；`asip/redact.py`/`tests/`/`.github/` → `K` | **先补基础 PR pytest/lint CI** + 收敛多分支漂移 |
| 8 | `oahcom/9router` | L2 / 4 位（`A` Chief、`B` `open-sse/`+`src/proxy.js`、`C` `src/app/`+`cli/`、`K` 安全鉴权/构建测试与简洁性） | `single_pr_squash` + Owner Gate | `open-sse/`/`src/proxy.js`/`src/sse/` → `B`；`src/app/`/`cli/`/`bin/` → `C`；`src/dashboardGuard.js`/`tests/`/`.github/` → `K` | **先补 PR lint/test/build CI** + 收敛 `main`/`master-oa` 漂移 |
| 9 | `oahcom/mc-decision-knowledge` | L1 / 3 位（`A` Chief、`B` `knowledge/`/`schemas/`/`prompts/`、`K` `scripts/`/CI/简洁性） | `single_pr_squash` + Owner Gate | `knowledge/`/`schemas/`/`prompts/`/`sources/` → `B`；`scripts/`/`.github/` → `K` | **先补 Schema 校验 + pytest CI** |
| 10 | `oahcom/opencode-supervisor`（私有） | L1 / 3 位（`A` Chief、`B` 督导核心逻辑、`K` 安全/测试与简洁性） | `single_pr_squash` + Owner Gate | 核心源码与 `prompts/` → `B`；`tests/`/`.github/` → `K` | **从零补 `.ai/BASELINE_PROMPT.md` + pytest CI** + 私有仓授权 |
| 观察 1 | `oahcom/MCP-SuperAssistant-G` | L1 / 3 位（如纳管） | `single_pr_squash` + Owner Gate | `chrome-extension/`/`packages/` → `B`；`scripts/gemini-bridge/`/`.github/` → `K` | 适配默认分支 `custom` + 补 `.ai/BASELINE_PROMPT.md` |
| 观察 2 | `oahcom/rmc-sandbox-connector` | L1 / 3 位（待主账号核权） | `single_pr_squash` + Owner Gate | 连接与保活脚本 → `B`；测试/CI → `K` | 需 `oahcom` 主账号确认活跃度与权限 |

---

## 10. 分阶段实施拆解与 PR 切分顺序

- **与在途 PR 依赖协调**：先放行 `aimba-release-train` 现存在途 PR（`#491` 证据工具链——注：其使 `release_train_preflight.py` 从 327 扩至 ~908 行、`#493` main_sync 合规——注：其使 `repo_profile.py` 增至 ~909 行并新增 `main_sync_compliance`、`#494` owner-gate 反饥饿、`#498` 跨日改基解除阻断）与 `vm43-ops` 在途 PR（`#201` deploy-gates 有界超时），再基于最新 `main` 切出本需求的 Phase 1 PR，避免大规模冲突并严守 `complexity-budget.json` 棘轮。
- **Phase 1（控制面底座，预计 5 个原子 PR）**：
  - PR 1A：`repo_profile` Schema v2（核心逻辑沉入 `_repo_profile_v2.py` 含 `sync_repo_dir`/`pending_cleanup_dir` 并兼容 `#493` `main_sync_compliance`、`#491` `release_train_preflight.py`）+ `owner_scope_roster` Schema v3 + 根治全库 9 处 `load_required_checks()` 与内部 AMBA 回退（含 `inline_checks`、`pr_preflight_cli.py`、`_pr_owner_gate_dispatch.py:532`）+ `CleanupWAL` 按仓隔离 + 共享 `_governance_path_guard.py`（主拦截挂入 `_release_train_auto_merge.py` 与 `release_train_selection.py` 选批，放行已获管理员人工 Approve 的日分支晋升）+ 清理 3 项既有测试卫生问题（`test_release_train_split_compat.py:26-31` 静默跳过 `pr_owner_gate.py`、收敛 3 处重复 Track B env 断言、将 0 用例 `test_git_gh_helpers_support.py` 重命名为 `_test_git_gh_helpers_support.py`）；
  - PR 1B：`_owner_approval_hmac` v2（建新表迁移含 `repo` 复合唯一键 + `hmac_version` 域分离）+ `owner_verdict` / `_owner_approval_stage` / `receipt_ledger` 去 `A–K` 与 AMBA 噪音外置（确保零余量老文件不增行）；
  - PR 1C：`_single_pr_owner_gate.py` + `release_train_single_pr.py` 接入完整 Owner Gate（复用 `_governance_path_guard.py`）+ `_eval_concurrency_pool.py` SQLite 租约并发槽位表（`eval_slots.sqlite3`）+ 多仓 `repo_baseline` 摘要适配（`<owner>/<repo>/baseline_digest.json`）；
  - PR 1D：`owner_gate_http_trigger.py` 多仓独立 CLI 入口 + `[aimba-health-v1]` `state=ready` + `is_eligible_release_pr` 按 `target_branch_pattern` 解耦 + 按仓动态路由 `attempt_state_file`/`sync_repo_dir` + OIDC 强绑定（`workflow_ref`/`ref` 提取 `token_pr`、`claims["sha"] == payload.github_sha` 与 PR `head.sha` 分离、SQLite `oidc_jti_replay.sqlite3`）+ `release_train_pr_gate.py` 补发 `repo`/`github_sha`、对齐 Gemini 回执并删除 L201-202 无限递归死函数 + 同 UID `SIGTERM` 真实子进程回收单测 + `--ensure-locks-all` + `--run-all-single-pr`；
  - PR 1E：顶层 `scripts/reusable/` 通用 CI 脚本（不占 `scripts/ci/` 配额）与 3 个 GitHub Reusable Workflows（40 位 SHA 固定，全部参数从 `github.*` 自取）。
- **Phase 2（宿主机运行面 + 4 样板仓，联动 `oahcom/vm43-ops#205`）**：
  - 按零中断顺序：先发布 Phase 1D 客户端 `release_train_pr_gate.py`，再在 `vm43-ops` 部署多仓 `provenance-verifier`（`server.py:210` 透传 `claims` + `StateDirectory=provenance-verifier`）、更新 `run_from_main.sh:60-66` 白名单加入 `owner_gate_http_trigger.py`、上线独立 `aimba-owner-gate-trigger.service`、`aimba-release-train-turbo@.service`（仅 2 大仓）+ 1 套统一 `aimba-release-train-single-pr.service/.timer`（覆盖全部 7 单 PR 仓）+ `aimba-lock-watchdog.service`（`--ensure-locks-all`）、`aimba-pr-preflight-stamp` 多仓化、`svc-deploy` 双档自动断言（复用 `SVC_DEPLOY_TURBO_*` 3600s + HTTP 守护进程 `ready`/`/healthz` 档位）；
  - `chatgpt-session-ops` 升级 `sync_repo_baselines.py`（沿用 `<owner>/<repo>/baseline_digest.json` + SSRF 白名单新增固定主机 `api.github.com`）；
  - 4 样板仓上线并实测（双轨验证）：`AiMemoryBrainArchitecture`（切 v2，`daily_batch_ff`）、`aimba-release-train`（`single_pr_squash` + Owner Gate + 自举验证）、`chatgpt-session-ops`（`single_pr_squash` + Owner Gate + 部署熔断）、`AiMemoryBrain`（第 2 个 `daily_batch_ff` Turbo 仓）。
- **Phase 3（剩余 6 核心活跃仓：5 业务仓 + `vm43-ops` 只读预审，合计 4 + 6 = 10 核心活跃仓）**：
  - 批次 1（已有 CI）：`ai-memory-adapter`、`vm43-ops`（`pre_review_only: true`）；
  - 批次 2（补 CI + 上线）：`auto-swicth-ip`、`9router`、`mc-decision-knowledge`、`opencode-supervisor`；
  - 统一更新 `docs/RELEASE_TRAIN_MANUAL.{zh-CN,en}.md` 与 `vm43-ops/docs/OPS_GUIDE.md`。

---

## 11. 独立对抗审稿记录与 v1.2 一致性闭环复盘

### 11.1 本地 Gemini 独立对抗审稿记录与修订追踪

- **审稿通道与账号**：本地电脑 Gemini Bridge（`127.0.0.1:3399`，`account=mo85500628@gmail.com`，`host=local`，`model=Neon`，`mode=task`，未占用 `nhong`/108 账号，会话 URL：`https://gemini.google.com/app/dd2c3801c7cc47b8`）。
- **初始裁决**：`REVISE_BEFORE_IMPL`（共提出 5 项 P0、3 项 P1、3 项 P2）。
- **逐条吸收与技术裁定**：
  1. **P0-1（OIDC 直连回退击穿 + 缺 `sha`/`aud`/`jti`）**：**完全吸收**——彻底移除 `pull_request` 直连仓内 workflow 回退，强制 pinned 40 位 SHA Reusable Workflow + 独立 `aud` + `claims["sha"]` + `jti` 防重放 + Reusable Workflow 内部禁信 caller `inputs`（全部从 `github.*` 自取）。
  2. **P0-2（跨 UID `-pgid` 杀树失效 + `flock` FD 继承泄漏）**：**完全吸收**——明确不依赖非 root `-pgid` 跨 UID 杀树，由 systemd `KillMode=control-group`（及按需 transient scope）内核原子清零；全局并发池改为 SQLite 租约槽位表（`/var/lib/aimba-release-train/eval_slots.sqlite3`），所有剩余 `flock` FD 强制 `O_CLOEXEC` + `close_fds=True`。
  3. **P0-3（SQLite 仅加 `repo` 列未重建唯一键 + `SIGKILL` 遗留永久脏占位）**：**完全吸收**——采用建新表迁移重建含 `repo` 复合唯一键 + `hmac_version` 列；所有尝试占位与并发槽强制携带 `lease_expires_at` 租约，遇 `SIGKILL` 自动过期回收。
  4. **P0-4（`vm43-ops` 仅软开关防合入击穿单向信任链）**：**完全吸收**——增加凭据层物理硬隔离，列车主 Token 对 `vm43-ops` 严禁写/管理权限，只读预审使用独立最小权限 Token。
  5. **P0-5（目标仓 `release-owners.json` / `required_ci` 单 PR 自削弱门禁）**：**完全吸收**——增加不可绕过的 `protected_governance_paths` 自动合入拦截器（含控制面自身核心调度脚本），必须人工 Approve + `CODEOWNERS` 硬锁。
  6. **P1-1 & P2-1（23+ systemd 单元过度设计 & `svc-deploy` 级联超时）**：**完全吸收**——7 个单 PR 仓裁掉独立常驻守护进程与独立 timer，合并为 1 套统一 `aimba-release-train-single-pr.timer` + 事件驱动 OIDC 网关；`svc-deploy` 周期断言仅针对当前部署目标单元且不抢占 LLM 槽位。
  7. **P1-2（公开仓可见性与 `repo-baselines` 目录边界说明）**：**明确技术裁定**——`aimba-release-train` 当前线上已是公开仓，各私有仓（`vm43-ops`、`opencode-supervisor`）的定制提示词与拓扑存于各自私有仓 `origin/main` 不会经控制面泄露；`/var/lib/so-mcp/repo-baselines` 为既有 `vm43-ops` 线上只读同步目录（零业务控制面 SQLite 表，已通过 `ReadOnlyPaths` 隔离），沿用只读复用而非重复建第二套同步目录，避免违反 `#353` 反重复造轮子原则。

### 11.2 独立冷启动子代理审查与 v1.2 一致性闭环复盘

- **审查发现**：第一轮独立冷启动审查子代理实测查出 6 项 v1.1 文档内部及跨 Issue（`#496` / `vm43-ops#205`）未同步修订矛盾（残留 `flock` 并发槽、未分层 `PGID` 与 `KillMode=control-group`、`vm43-ops#205` 残留已废弃模板单元、`RepoProfile` v2 `baseline` 嵌套与平铺冲突及 `owner_gate_and_review_evidence` 旧字段残留、`chatgpt-session-ops` 熔断路径由历史 `_2f` 漂移为 `__`、样板仓 3/4 及剩余仓计数与在途 PR `#498` 遗漏）+ 2 处失实源码行号（`opt/provenance-verifier/config.py:14,41-42` 与 `bin/aimba-pr-preflight-stamp:65,68,75,103,604`）+ 1 项全库既有测试弱化（`test_release_train_split_compat.py:26-31` 于 commit `51ddf70` 静默跳过 `pr_owner_gate.py`）。
- **根因复盘与制度闭环**：上述矛盾源于 v1.1 吸收 Gemini 审稿修订时仅更新了核心设计章节，未执行“全文关键词回扫 + 跨仓联动 Issue 同步 + 现网 Profile 原路径核验”。v1.2 已一次性闭环全部 6 项一致性缺陷与 2 处行号、将 `test_release_train_split_compat.py` 纳入 Phase 1A 必做测试卫生治理项、同步修订 `#496` 与 `vm43-ops#205` 并 rebase 至最新 `origin/main`，后续所有文档修订均强制执行“全文 + 跨 Issue 关键词一致性自动化扫描”后再提交。

### 11.3 第二轮独立冷启动子代理复审与 v1.3 细部封口

- **复审结论与新发现**：第二轮独立冷启动审查子代理独立复核全部 21 处跨仓源码行号与 CI Run `51951563024`（`1772+42 passed, 926 subtests, skipped=0`），确认 v1.1 的 6 项一致性缺陷与 2 处错行号已 100% 闭环，同时新挖出 2 项 P1 架构细部与 3 项 P2 细部（加源码核查确认在途 PR `#493` 使 `repo_profile.py` 扩至 ~909 行并新增 `main_sync_compliance`）：
  1. **P1-1（`protected_governance_paths` 仅挂载 `single_pr_squash` 遗漏 `daily_batch_ff`）**：已抽离共享 `_governance_path_guard.py` 同步接入 `daily_batch_ff` 与 `single_pr_squash` 双模式。
  2. **P1-2（pinned 40 位 SHA Reusable Workflow 下 `token_pr` 提取源与 `claims["sha"]` 语义差异）**：已明确改由 `claims["workflow_ref"]` + `claims["ref"]` 提取并交叉校验 `token_pr`（替代现网 `owner_gate_http_trigger.py:193-198` 从 `job_workflow_ref` 提取），并显式区分 `claims["sha"] == payload.github_sha`（`pull_request` 临时合并提交 SHA）与 GitHub API 权威 PR `head.sha`，避免线上 100% 误杀 `403`。
  3. **P2-1/2/3（`jti` 持久化、`chatgpt-session-ops` 完整 9 项必过 CI、PR `#493` 协同与 `#496` 评论同步）**：已明确 `jti` 防重放落盘 SQLite；§4.1 示例补齐现网全部 9 项 `required_ci.checks` 防迁移误降级；§5/§10 固化 `_repo_profile_v2.py` 隔离承载 v2 逻辑并兼容 `#493` `main_sync_compliance`；同步更新 `#496`、`vm43-ops#205` 与 `#496` 进度评论。

### 11.4 第三轮独立冷启动子代理复审与 v1.4 源码级链路封口

- **复审结论与新发现**：第三轮独立冷启动审查子代理实测复核全部 21 处跨仓源码行号与 CI Run `51953267937`（`1772+42 passed, 926 subtests, skipped=0`）100% 吻合，同时深入源码与宿主机 systemd 单元新挖出 3 项 P1 源码级链路缺口（并经全库穷尽 grep 将无参 `load_required_checks()` 完整定位至全部 4 处）：
  1. **P1-1（`provenance-verifier.service` 跨 UID 沙箱写冲突）**：实测 `vm43-ops:systemd/provenance-verifier.service:8-9,20,27` 以 `User=so-mcp` + `ProtectSystem=strict` 运行，无权写 `root` 属主的 `/var/lib/aimba-release-train/oidc_jti_replay.sqlite3`。v1.4 彻底删除共享路径表述，强制 `provenance-verifier.service` 使用 `StateDirectory=provenance-verifier` 独占落盘 `/var/lib/provenance-verifier/oidc_jti_replay.sqlite3`，与 8794 的 `/var/lib/aimba-release-train/oidc_jti_replay.sqlite3` 物理分库。
  2. **P1-2（`_governance_path_guard.py` 在 `daily_batch_ff` 挂错主边界导致漏拦与晋升死锁）**：实测 `pr_owner_gate.py:537` 经 `_release_train_auto_merge.py` 自动合入 `release/YYYY-MM-DD`。v1.4 明确主拦截边界为 `_release_train_auto_merge.py` + `release_train_selection.py`（未合入 PR 选批）+ `release_train_single_pr.py`，且明确管理员人工 Approve 并合入日分支的合法治理提交可正常晋升 `main`。
  3. **P1-3（遗漏其余无参 `load_required_checks()` 调用点）**：全库穷尽 grep 查明共 4 处无参调用（`release_train_locking.py:210,415`、`release_train_stages.py:74,145`），v1.4 已全部纳入 Phase 1A 一并根治。
- **根因复盘**：上述 3 项缺口源于 v1.3 增量修补时未回查宿主机 systemd `User=`/`ProtectSystem=` 权限、未完整追踪 `daily_batch_ff` 两段式 `PR → release/* → main` 合入链、以及未对 `load_required_checks` 做全库穷尽 grep。后续凡新增落盘路径、安全拦截器或修复跨仓函数签名，均强制执行“systemd 沙箱权限核验 + 全链路入口追踪 + 全库调用点穷尽 grep”三步自检。

### 11.5 第四轮独立冷启动子代理跨三仓全链路审计与 v1.5 端到端封口

- **审计发现与源码复核**：第四轮独立冷启动审查子代理脱离文档局部框架、沿 3 仓端到端调用链穿透源码，在确认全部 21 处既引行号 100% 准确的基础上，新挖出 **2 项 P0 + 5 项 P1 + 2 项 P2** 真实调用链与契约缺口（规划阶段已逐行复核并同步穷尽扫描全库 13 处 `/var/lib/aimba*` 持久化路径）：
  1. **P0-1（OIDC 网关 → 单 PR 仓 / `vm43-ops` 控制链 3 处断点）**：`owner_gate_state.py:253-265` 硬校验 `RELEASE_BRANCH_RE` 致单 PR 仓 100% 误返 `ineligible_pr`；`_release_train_turbo_helpers.py:544,582-583` 与 `owner_gate_http_trigger.py:363-367` 共用单一 `aimba-sync-repo` 与 `attempt_state_path` 致并发踩踏；`owner_gate_http_trigger.py` 缺 `__main__` 入口且被 `vm43-ops:opt/aimba-release-train/run_from_main.sh:60-66` 白名单拒启。v1.5 全部补齐。
  2. **P0-2（`CleanupWAL` 缺 `"repo"` 字段且共享 `pending-cleanup/`）**：`_release_train_promotion_split_helpers.py:223-238,321-330,502-559` 崩溃 GC 存在跨仓误清风险。v1.5 强制写入 `"repo"` 并按仓隔离 `state_isolation.pending_cleanup_dir`。
  3. **P1-1~P1-5**：① `load_required_checks()` 升级为覆盖全库 9 处调用点 + 移除 `release_train_selection.py:92,96` 内部 AMBA 回退 + 适配 `inline_checks` 与 `default_branch`（同步纳入 `pr_preflight_cli.py` 与 `_pr_owner_gate_dispatch.py:532`）；② 纳入 `release_train_pr_gate.py` 补发 `repo`/`github_sha`、对齐 Gemini 回执、删除 L201-202 无限自递归死函数（commit `e227356c` / PR `#414`），并明确 `provenance-verifier/server.py:210` `claims` 透传与零中断灰度顺序；③ 彻底撤销平行新 env 命名，复用既有 `AIMBA_OWNER_GATE_HTTP_STOP_GRACE_SECONDS` 与 `SVC_DEPLOY_TURBO_*`（保留 3600s 上限），新增 `SVC_DEPLOY_HTTP_TRIGGER_READY_WAIT_SECONDS` 区分 HTTP 守护进程门禁档位；④ 固化 `complexity-budget.json`（79/79 文件、42643/42690 SLOC、2 老文件 0 余量）与 `#491`/`#493` 协同策略，将可复用目标仓 CI 脚本迁至顶层 `scripts/reusable/`；⑤ 统一 `sync_repo_baselines.py` `<owner>/<repo>/baseline_digest.json` 两级目录规范与 `api.github.com` 固定主机 SSRF 白名单。
  4. **P2**：rebase 至最新 `origin/main`（`8308cd86`，含 `#501`）、更新 CSO 实测在途 PR 数（`4`）、新增 `§1.3` 关键专业名词释义表并纳入 3 项既有测试卫生清理。
- **根因复盘**：前 3 轮仅围绕已引行号与局部增量自检，未执行跨 3 仓端到端调用图穿透与反向依赖/棘轮扫描；后续所有跨仓架构 PR 固化四步硬自检：① 端到端入口→状态→部署调用链穿透；② 全库持久化路径按仓核对；③ `complexity-budget.json` 余量与在途 PR 碰撞预检；④ 既有 env 与目录规范优先复用检索。


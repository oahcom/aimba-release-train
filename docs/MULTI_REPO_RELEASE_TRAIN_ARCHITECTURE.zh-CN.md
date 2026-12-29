# 多仓库统一发布列车与 AMBA 规范下放架构设计（Multi-Repo Release Train Architecture）

> **English counterpart / 英文对应文档：** [MULTI_REPO_RELEASE_TRAIN_ARCHITECTURE.en.md](MULTI_REPO_RELEASE_TRAIN_ARCHITECTURE.en.md)
>
> - **总需求 Issue**：`oahcom/aimba-release-train#496`
> - **宿主机运行面联动 Issue**：`oahcom/vm43-ops#205`
> - **设计状态**：【架构设计 v2.0（承接 v1.9；已同步 2026-12-29 控制面全栈 `#504`–`#532` 至 `main@2db16b38`、`vm43-ops#208/#215/#218` 至 `main@06fb75ac`、`chatgpt-session-ops#722` 至 `769f6db8`，记录 4 个零依赖绿灯治理/卫星仓 PR 已安全合并，并闭环本机 Pro Gemini 独立复核 `CONDITIONAL_GO` 提出的两项 `P2-1`/`P2-2`；**控制面全栈与宿主机运行面 PR 仍【PR 未合入】，`vm-43-ubuntu` 线上运行态 0% 变更**）】
> - **基线锚点（2026-12-29）**：
>   - `oahcom/aimba-release-train` `origin/main`：`2db16b38e9e097829b236cd293beceb24bfa265a`（已吸收 `#503`、`07475d37`、`3fde5bb1`、`#511`；`branches/main` 报 `protected: true`，当前 Token `admin: false` 致保护细项 API `404`，`force_push`/删除防护细项待 `oahcom` 管理员核验，记为 `BLOCKER-2`）
>   - `oahcom/vm43-ops` `origin/main`：`06fb75ac9c64ab775dd7a29f3edba009e546a75c`（已合入纯 `.ai/owners/**` PR `#213`；前锚点 `af732510`；`vm-43-ubuntu` 宿主机仍运行旧快照 `f35b819d`，实机部署与验收记为 `BLOCKER-3` `NOT RUN`）

---

## 1. 背景、【线上现状】与 L0 不可破坏不变量

### 1.1 【线上现状】精确盘点
当前生产环境虽已通过 `#320` 与 `oahcom/vm43-ops#160` 确立 `oahcom/aimba-release-train` 为全生产唯一统一发布列车，并落地了 `scripts/ci/repo_profile.py` 与 3 份静态 Profile，但完整 AMBA 发布列车能力（Owner Gate、Stage 1→Stage 2 物理盲审、OIDC 实时触发、Provenance 溯源验签、基线摘要、多仓状态隔离）仍仅服务 AMBA 单仓：

1. **现役 Profile 现状**：
   - `oahcom/AiMemoryBrainArchitecture`（`enabled: true`）：`daily_batch_ff` + 11 位 Owner（A–K）+ `aimba_digest` + Turbo 常驻。
   - `oahcom/chatgpt-session-ops`（`enabled: true`）：`single_pr_squash` + 仅 2×2 `gemini_receipts` + `so-mcp` 自动部署熔断（无 Owner Gate、无 OIDC 触发）。
   - `oahcom/aimba-release-train`（`enabled: false`）：`single_pr_squash` + 无审查证据门禁。
2. **源码级实测的 7 类单仓硬编码阻塞点与现网隐患**：
   - **Owner 字母与结构硬编码**：`owner_scope_roster.py:84-87`（v2 强校验 `"J"`/`"K"` 存在、L333 硬编码 `B–K`）、`_owner_approval_hmac.py:47,370`（`^[A-K]$`）、`release_train_receipt_ledger.py:67-68,222`（`[A-K]`）、`owner_verdict.py:67,387,738-764,1445`（硬编码 `chatgpt-session-contract-v2.zh-CN.md`、`owner[ \t]+[a-k]` 冲突扫描 + 默认回退 AMBA）、`_owner_approval_stage.py:140,143,183,211,230`（硬编码全局契约路径、`Owner B–K` 与 AMBA 专属历史噪音豁免 `AID-2027-018` / `Work Item manifest schema`）。
   - **合并模式与评审门禁耦合**：`repo_profile.py:317-356` 强制 `single_pr_squash` 只能用 `gemini_receipts`，禁止挂接 `owner_gate_and_review_evidence` 与 `require_linked_issue`。
   - **单租户运行态文件、克隆目录、CleanupWAL 与基线路径**：`owner_gate_state.py:658`（`pr_owner_gate_attempts.json`）、`_release_train_integrated_conflict_guard.py:21`（`integrated_conflict_replay_state.json`）、`_release_train_turbo_lifecycle.py:574` & `_release_train_turbo_helpers.py:544,582-583`（共用单一 `/var/lib/aimba-release-train/aimba-sync-repo` 并互相 `git remote set-url origin` 踩踏）、`_release_train_promotion_split_helpers.py:223-238,321-330,502-559`（多仓共享 `pending-cleanup/` 且 `CleanupWAL` 未写入 `"repo"` 字段致崩溃 GC 跨仓误清）、`release_train_turbo.py:146` / `chatgpt_eval_dispatch.py:64,184` / `release_train_preflight.py:24` 强绑定 `/var/lib/aimba/baseline_digest.md`、`mirror.git` 与 `status.json`。
   - **OIDC 触发网关单仓耦合与单 PR 控制链断点**：`owner_gate_http_trigger.py:75,94,111,195,249,346,363-367,388` 仅支持单一 `allowed_repository` 与单一 `self.attempt_state_path`、无 `__main__` 独立入口且内嵌于 AMBA Turbo 进程独占 `127.0.0.1:8794`；其调用的 `owner_gate_state.py:247-265`（`is_eligible_release_pr`）硬校验 `RELEASE_BRANCH_RE.fullmatch(base_ref)`（仅放行 `release/YYYY-MM-DD`，100% 误拒目标 `main` 的 7 个单 PR 仓与 `vm43-ops`）；宿主机 `oahcom/vm43-ops:opt/aimba-release-train/run_from_main.sh:60-66` 入口白名单仅放行 `release_train.py|release_train_turbo.py` 直接拒启 `owner_gate_http_trigger.py`。
   - **跨仓 `required_ci` 回退漏洞与 `origin/main` 硬编码**：全库实测 **10 处** 非测试 `load_required_checks()` 调用点——4 处无参（`release_train_locking.py:212,395`、`release_train_stages.py:75,165`）+ **6 处**带 `repo_root`（`_release_train_auto_merge.py:751`、`_release_train_turbo_helpers.py:656`、`release_train_locking.py:501` [经 `release_train.py:482` 注入]、`release_train_main_sync.py:830`、`release_train_preflight.py:302`、`release_train_stages.py:228`）；函数内部 `release_train_common.py:571-591` 对 `inline_checks` 仓强查缺失的 `main-required-contexts.json` 抛 `RuntimeError`，`release_train_selection.py:56,96,130,172` 与 `release_train_github.py:580` 保留 AMBA 专属 `REQUIRED_CHECKS` 默认值/静默回退，且 `release_train_selection.py:61,137` 硬编码 `REQUIRED_CHECKS_APP_ID = 15368`；同源硬编码还遍布 `pr_preflight_cli.py:398,872`（默认读控制面 `DEFAULT_CONFIG_PATH`）、`release_train_eleven_questions.py:41`（`DEFAULT_TARGET_REPO = "oahcom/AiMemoryBrainArchitecture"`）及 **7 个** `main`/`origin/main` 硬编码模块（`_pr_owner_gate_dispatch.py:509,514,524,529`、`release_train_locking.py:206,252-253,403,416,498,521`、`release_train_phase2.py:237,451,562,595,599`、`release_train_convergence_evidence.py:133,234,265`、`release_train_convergence_runner.py:441`、`release_train_main_sync.py:803,814,887,890`、`release_train_promotion_split.py:89,380,435`）。
   - **HMAC v1 缺显式 `repo` 绑定、现网 POSIX 锁裸 `os.open` 漏洞与 PR Gate 客户端契约脱节**：`_owner_approval_hmac.py:51-55,338-351` 表结构与 HMAC 签名载荷未包含 `repo` 字段；更严重的是，`_owner_approval_hmac.py:303`（commit `9ba9c44` / PR `#440`）在 `_open_attestation_db_rw(att_db)` 中直接对 `att_db` 执行 `os.open` + `os.close`，因变量名 `att_db` 未被 `test_release_train_sqlite_posix_lock_guard.py:40-66` 收录而被 AST 护栏漏网，在多线程 OIDC 网关下会直接释放同进程 SQLite `fcntl(F_SETLK)` 锁；同时 `release_train_pr_gate.py:254-276` 上报 `/v1/provenance/verify` 时未发 `repo` 与 `github_sha`、L175-179 仍硬拒 Gemini 回执，且 L201-202 遗留无条件无限自递归死函数 `_attach_supersedes_and_body_sha`（commit `e227356c` / PR `#414`）。
   - **宿主机单租户瓶颈与存量 `ops-manifest.json` 历史约束**：`oahcom/vm43-ops:opt/provenance-verifier/config.py:14,41-42`（全文共 65 行）仅允许单仓且 `server.py:210` 丢弃 `verify_token` 返回的 `claims`、`provenance.py:891,906,966,981` 全用单仓 `config.allowed_repository`、`bin/aimba-pr-preflight-stamp:65,68,75,103,604` 白名单仅含 AMBA、`systemd/aimba-lock-watchdog.service:29` 硬编码 3 仓、`opt/aimba-release-train/run_from_main.sh:60-66` 仅放行 2 入口；此外，`oahcom/vm43-ops:ops-manifest.json:120` `retired_files` 现仍硬列 `/etc/systemd/system/aimba-owner-gate-trigger.service`（源于 commit `b38ca0f8` / `#192,#194` 将独立 `/opt/owner-gate-trigger` 合并进 `aimba-release-train-turbo.service`），现网 `aimba-release-train-turbo.service:47-52` 占用 `127.0.0.1:8794` 且 `lib/aimba_turbo_deploy_gate.py:614-623` 按 `AIMBA_OWNER_GATE_HTTP_TRIGGER_ENABLED=1` 探活内嵌 `8794`，现网 `aimba-release-train-cso.service`（`ops-manifest.json:39-40,104,115`）刻意省略 `User=root`（commit `08955b51` / `#181` 保留 `CAP_SETUID`）并依赖 9 条 `ReadWritePaths`（L21）。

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
| **SQLite `journal_mode=DELETE` vs `WAL` + `BEGIN IMMEDIATE`** | `DELETE` 提交后删除回滚日志、无 `-shm/-wal` 文件，允许无目录写权限的非 root 进程安全 `mode=ro` 只读（用于 `owner_approval_attestations.sqlite3`）；`WAL` 允许单 UID 进程并发读写，配 `BEGIN IMMEDIATE` 避免升级锁死锁（用于单 UID 独占的 `eval_slots.sqlite3` 与按 UID 分库的 `oidc_jti_replay.sqlite3`）。 |
| **POSIX `fcntl(F_SETLK)` 进程级锁释放陷阱** | Linux 上 POSIX 字节锁绑定 `(进程, inode)`：同进程内对 SQLite 文件裸调 `os.open` 后再 `os.close`，会瞬间释放该进程全部 SQLite 连接在该文件上的锁，多线程下可致数据损坏或 `SIGBUS`。 |
| **`flock` / `O_CLOEXEC` / `PGID` / `KillMode=control-group`** | `flock` 为内核文件锁，`O_CLOEXEC` 防止 `exec` 子进程继承锁句柄；`PGID` 仅限同 UID 子进程组收割，跨 UID 或 `setsid()` 生产常驻树统一由 Linux cgroup（`KillMode=control-group`）内核原子清零。 |
| **`CleanupWAL`** | 列车运行前将临时目录与远端临时分支原子落盘的清理预写日志，遇 `SIGKILL` 强杀后由下次启动 GC 幂等清理残留。 |
| **SLOC / CC / 棘轮（Ratchet）** | `SLOC` 为非空非注释有效代码行数，`CC` 为圈复杂度；棘轮指只允许下降/持平、不得突破 `complexity-budget.json` 与单文件行数门禁上限的 CI 静态检查。 |
| **`daily_batch_ff` vs `single_pr_squash`** | 前者按日汇集 PR 到 `release/YYYY-MM-DD` 批量 Fast-Forward 晋升 `main`；后者单 PR 经门禁后直接 Squash 合入 `main`。 |
| **11 问（`AIMBA_ELEVEN_QUESTIONS_AUDIT`）vs 12 问（`CORE_TWELVE_QUESTIONS`）** | 二者均面向 **Owner 审批环节**（非 PR 正文自检）：`require_eleven_questions` 控制 `release_train_eleven_questions.py:23-50` 对 **Owner 审批回复中 `Q1–Q11` 审计块的强制机器校验**；`_owner_approval_stage.py:163-173` 的“核心 12 问审阅清单”是注入 Owner 审阅提示词的指导清单（明确“无需逐条机械填空”）。 |

---

## 2. 已拍板的 7 项核心架构决策（结果 + 理由 + 全部候选选项）

| # | 决策主题 | 全部候选选项 | 最终决策 | 决策理由 |
| :-: | :--- | :--- | :--- | :--- |
| D1 | 活跃仓库纳管边界 | A. 全量 30 仓（当前 Token `gh repo list oahcom` 可见 29 仓 + 不可见私有仓 `rmc-sandbox-connector` 1 仓）一刀切<br>B. 仅 `repo-baselines.json` 9 仓<br>C. 核心 10 活跃仓 + 2 观察仓（含 `rmc-sandbox-connector`），排除 18 仓（`10+2+18=30`） | **采用 C** | 18 个排除仓均为停更仓、0 提交空仓、一次性实验仓或未魔改上游 Fork；`opencode-supervisor` 为活跃私有仓需补录 |
| D2 | 下放规范范围 | A. 全量照搬 AMBA 40 wf + 220 脚本<br>B. 仅下放 CSO 极简版（无 Owner Gate）<br>C. 下放完整 6 大发布列车治理内核，剥离纯架构文档专有门禁 | **采用 C** | 完整兑现定制 Owner 审批/双审 V2/OIDC/看门狗/预检能力，避免代码仓被 `GOV-DOC` 与强双语门禁卡死 |
| D3 | 合并模式与门禁解耦 | A. 全仓强制 `daily_batch_ff`<br>B. 全仓强制 `single_pr_squash`<br>C. 解耦合并形态与评审门禁，双模式均支持完整 Owner Gate | **采用 C** | 2 个大仓（AMBA、`AiMemoryBrain`）用 `daily_batch_ff`；7 个业务仓用 `single_pr_squash + Owner Gate` 免每日分支同步摩擦；`vm43-ops` 仅只读预审 |
| D4 | 定制 Owner 配置真相源 | A. 全放控制面 `aimba-release-train`<br>B. 全放目标仓无共享<br>C. 全局契约/12 问/Schema v3 在控制面，定制路由与提示词在目标仓 `origin/<default_branch>` | **采用 C** | 目录边界随业务仓演进，单真相源避免跨两仓改配置；从可信 `origin/<default_branch>` 读取防 PR 篡改自身规则 |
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
    OGT -->|"AIMBA_PRE_REVIEW_ONLY_GH_TOKEN\n(零写权限, pre_review_only=true)"| VM43

    ART <-->|"SQLite 租约并发槽\n/var/lib/aimba-release-train/eval_slots.sqlite3"| Eval["Gemini Bridge (3394/3393) + so-mcp ChatGPT 回退"]
    PV -->|"只读 SQLite authorizer"| DB["/var/lib/so-mcp/work-items.sqlite3\n+ receipts.sqlite3"]
    ART -->|"HMAC v2 (DELETE + flock, 含 repo 列)"| AttDB["/var/lib/aimba-release-train/owner-attestations/\nowner_approval_attestations.sqlite3"]
    Sync["repo-baselines-sync.timer"] -->|"每仓原子落盘"| BL["/var/lib/so-mcp/repo-baselines/<owner>/<repo>/baseline_digest.json"]
    Single -->|"可选 post_merge_deploy"| Deploy["sudo /usr/local/sbin/svc-deploy <service>\n忙态重启 cgroup 清零 + 周期产出断言"]
```

### 信任与隔离边界
1. **凭据层、GitHub 服务端最小权限与代码路由三重硬隔离**：`so-mcp` 仅持只读 PAT（`/etc/so-mcp/repo-baselines-sync.env`）；Owner HMAC 密钥（`/etc/aimba/owner-approval-hmac.key`）与 Ed25519 私钥（`/etc/aimba-owner-gate/signing.key`）严格 `0400/0600 root:root`，非 root 仅能通过 `aimba-pr-preflight-stamp` 白名单包装器调用；**`oahcom/vm43-ops` 实行“代码路由 + GitHub 服务端发行端最小权限 + 宿主机部署”三重零写防御**：仅校验 `AIMBA_PRE_REVIEW_ONLY_GH_TOKEN != GH_TOKEN` 字节不等**不足以证明** `permissions(token) ⊆ read + PR comment`（另一枚拥有 `contents:write` 的 PAT 同样满足字节不等），因此该凭据**必须由独立 GitHub App Installation 或 GitHub 端强制最小权限主体签发**——明确仅授 `contents:read` + `pull_requests:write`（PR 评论）并严禁 `contents:write`、`administration:write`、`actions:write` 与分支保护写权限；控制面除校验非空、无控制字符、且与主 `GH_TOKEN` 字节不等外，还必须在部署前与网关启动期执行**权限探针断言**（查询仓库/安装权限元数据，凡检测到 `push`/`admin`/`contents:write`/`administration:write`/`actions:write` 或探针无法证实最小权限立即 Fail-Closed 拒启），并在 `pre_review_only: true` 下代码级强制禁用全部写副作用（`_default_rerun_failed_pr_gate`/`_default_remove_retry_label`/`auto_squash_merge`/`lock_branch`/`reconcile_integration_release_protection`）。
2. **状态隔离与租约回收边界**：每仓独占 `lock_file`、`<lock_file>.tx.json`、`status-<slug>.json`、`attempts-<slug>.json`、`integrated-conflict-<slug>.json`、`sync_repo_dir`（`/var/lib/aimba-release-train/sync-repos/<slug>`，消除多仓共用 `aimba-sync-repo` 并发 `set-url` 踩踏）、`pending_cleanup_dir`（`/var/lib/aimba-release-train/pending-cleanup/<slug>`，`CleanupWAL` 强写 `"repo"` 字段且 GC 启动时核对仓库身份与目录归属防跨仓误清）、`circuit_breaker_path`（存量 `oahcom/chatgpt-session-ops` 保留既有 URL 编码路径 `circuit-open-oahcom_2fchatgpt-session-ops.json` 保障升级窗口不断开既有熔断状态；新纳管带 `deploy_service` 的仓库使用 `circuit-open-<slug>.json`，全部由 Profile 显式声明）、`mirror-<slug>.git`（跨仓唯一性由 `load_all_repo_profiles()` 启动时 Fail-Closed 校验）；所有尝试占位与全局评审并发槽强制携带 `lease_expires_at` 租约时间戳，进程被 `SIGKILL` 强杀后由服务端自动回收，杜绝永久死锁；**OIDC `jti` 防重放表按服务 UID 与 systemd 沙箱物理分库**——`aimba-owner-gate-trigger.service`（`root` + `UMask=0077`）写 `/var/lib/aimba-release-train/oidc_jti_replay.sqlite3`，`provenance-verifier.service`（`User=so-mcp` + `ProtectSystem=strict`）通过 `StateDirectory=provenance-verifier` 独占写 `/var/lib/provenance-verifier/oidc_jti_replay.sqlite3`，严禁跨 UID 共用；`owner_approval_attestations.sqlite3` 保持 `journal_mode=DELETE`（`0644` 文件 + `0755` 目录 + `_attestation_write_lock` 写序列化）以保障非 root `ubuntu` 进程通过 `pr_preflight_cli.py:331` `open_readonly_sqlite` 安全只读。
3. **代码、配置与防自削弱门禁边界**：目标仓的 `release-owners.json`、Owner 提示词、必需 CI 文件一律从 `origin/<default_branch>` 可信引用读取；目标仓调用的 Reusable Workflows 一律固定 40 位 commit SHA 且**严禁信任 caller `inputs` 传入的 `repo`/`pr`/`sha`**（全部从 `github.*` 上下文自取）；同时在控制面内置**不可绕过的共享受保护治理路径拦截器（`_governance_path_guard.py` / `protected_governance_paths`）**，主拦截点覆盖全部自动合入/自动整合入口——① `scripts/ci/_release_train_auto_merge.py`（`daily_batch_ff` PR → `release/YYYY-MM-DD` 自动 Squash 合入）、② `scripts/ci/release_train_selection.py`（挑选未合入开放 PR 自动整合进入日分支时）、③ `scripts/ci/release_train_single_pr.py`（`single_pr_squash` PR → `main` 自动 Squash 合入）——任何改动 `scripts/ci/config/release-owners.json`、`.ai/owners/**`、`scripts/ci/config/main-required-contexts.json`、`.github/workflows/**`（及 `aimba-release-train` 核心调度脚本）的 PR **一律禁止自动合入**，必须管理员人工 Approve + `CODEOWNERS` 硬锁；已获管理员人工 Approve 并合入日分支的合法治理提交可正常晋升 `main`，杜绝永锁 `main` 晋升。

---

## 4. 核心配置 Schema 规范（Fail-Closed）

### 4.1 `RepoProfile` Schema v2（`scripts/ci/config/repo-profiles/<owner>__<repo>.json`）
- 兼容过渡：控制面同时支持 `schema_version: 1`（存量过渡）与 `schema_version: 2`（多仓标准）；禁止未知字段（`extra` 一律抛 `RepoProfileError`）；拒绝任何符号链接与相对路径。
- **关键变更**：
  1. 解除 `single_pr_squash` 与 `gemini_receipts` 的强绑定：`single_pr_squash` 允许选择 `review_gate.provider` 为 `"owner_gate_and_review_evidence"` 或 `"gemini_receipts"`，并允许 `require_linked_issue: true | false`。同时实施 **Fail-Closed 互斥约束**：当 `review_gate.provider == "owner_gate_and_review_evidence"` 时，强制要求 `clean_review_rounds == 0`、`reviews_per_round == 0`、`gemini_hmac_key_path is null`（与现网 `oahcom__AiMemoryBrainArchitecture.json:18-20` 保持一致，杜绝双模歧义），否则抛 `RepoProfileError`。
  2. 新增 `pre_review_only: bool`（默认 `false`）与 `github_auth_mode: "default" | "readonly_comment_only"`（默认 `"default"`）：当且仅当 `enabled: false`、`pre_review_only: true`、`github_auth_mode: "readonly_comment_only"` 且 `governance_flags.auto_squash_merge: false`（如 `oahcom/vm43-ops`）时，允许 OIDC 触发只读 Owner Gate 预审评论；所绑定的 `AIMBA_PRE_REVIEW_ONLY_GH_TOKEN` 必须来自服务端强制最小权限主体（独立 GitHub App Installation，禁 `contents:write`/`administration:write`/`actions:write`）并通过启动期/部署前权限探针断言（单靠字节不等不构成权限证明），严禁任何自动合入、解锁、重跑 CI、删标签与看门狗操作。
  3. 新增 `owners_config_source`（`"target_origin_main"` | `"control_plane"`，多仓默认 `"target_origin_main"`）。
  4. 新增 `review_gate.non_blocking_baseline_noise: list[str]`（将 AMBA 专属噪音豁免从 `_owner_approval_stage.py` 移入 AMBA Profile，其他仓默认为空列表 `[]`）。
  5. 沿用并平铺扩展既有 `review_gate` 基线字段（向后兼容 `repo_profile.py:59` 既有的 `review_gate.baseline_mode`）：`review_gate.baseline_mode`（`"repo_baseline" | "aimba_digest"`）、`review_gate.baseline_digest_path`（绝对路径，沿用 `sync_repo_baselines.py:364` 既有两级目录 `/var/lib/so-mcp/repo-baselines/<owner>/<repo>/baseline_digest.json`）、`review_gate.baseline_max_age_seconds`（整数，有界 `[60, 86400]`）。
  6. 新增 `oidc_trigger`: `{ "enabled": bool, "caller_workflow_path": ".github/workflows/owner-gate-oidc-trigger.yml", "reusable_workflow_ref_prefix": "oahcom/aimba-release-train/.github/workflows/reusable-owner-gate-oidc.yml@" }`。
  7. 扩展 `state_isolation`：补齐 `integrated_conflict_state_file`、`git_mirror_path`、`sync_repo_dir`（`/var/lib/aimba-release-train/sync-repos/<slug>`）与 `pending_cleanup_dir`（`/var/lib/aimba-release-train/pending-cleanup/<slug>`）共 7 个隔离路径并全部纳入跨 Profile 唯一性防碰撞校验；`post_merge_deploy.circuit_breaker_path` 对存量 `chatgpt-session-ops` 保留原 `_2f` 路径以保障零迁移风险，新仓采用 `circuit-open-<slug>.json`。
  8. 新增精简且 **100% 有控制面消费点** 的 `governance_flags`: `{ "require_eleven_questions": true, "auto_squash_merge": true }`——① `require_eleven_questions` 由真实调用链 10 模块（`release_train_eleven_questions.py:23-50`、`owner_verdict.py`、`pr_owner_gate.py`、`_pr_owner_gate_dispatch.py`、`_pr_owner_gate_release_approval.py`、`_owner_gate_receipt_reuse.py`、`owner_gate_state.py`、`pr_preflight_cli.py`、`release_train_prompt_budget.py`、`release_train_receipt_ledger.py`）消费，控制 **Owner 审批回复中的 `AIMBA_ELEVEN_QUESTIONS_AUDIT`（Q1–Q11）强制机检开关**（注：`release_train_evidence.py` 0 引用，且区别于 `_owner_approval_stage.py:163-173` 提示词内的指导性 12 问审阅清单）；② `auto_squash_merge` 由 `_release_train_auto_merge.py` / `pr_owner_gate.py` 消费（`pre_review_only: true` 时强制 `false`，否则 Fail-Closed）；同时因 `release_train_selection.py:137` 现仍硬编码 `REQUIRED_CHECKS_APP_ID = 15368`，`required_ci.source == "inline_checks"` 在 Phase 1A 校验期暂时 Fail-Closed 拒绝非 `15368` `app_id`（直至 `evaluate_checks` 支持 per-check `app_id`）；**不引入无控制面消费者的伪字段**（双语文档同步属于目标仓自身 CI 职责，不由控制面 Profile 冗余建模）。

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

### 4.2 `release-owners.json` Schema v3（各目标仓 `origin/<default_branch>:scripts/ci/config/release-owners.json`）
- 向下兼容读取 v1/v2（AMBA 现有 v2 配置零中断）；新仓统一采用 `schema_version: 3`。
- **v3 校验硬规则（Fail-Closed）**：
  - `repo`（必填）：必须精确匹配当前执行的目标仓库 slug（防拷贝错仓）。
  - `chief_owner`（必填）：必须在 `owners` 中存在且该条目 `is_chief_owner === true`，且全表有且仅有 1 个 `is_chief_owner === true`。
  - `owners`：总数必须在 `[2, 16]`（至少 1 名 Chief + 1 名 Stage 1 Owner）；**不再强制要求字母 `"J"` 或 `"K"`**。
  - **Owner ID 严格词法**：每个 key 必须匹配 `^[A-Z][A-Z0-9_]{0,15}$` 且禁止保留词 `{"ALL", "NONE", "AUTO", "UNKNOWN", "BATCH_BLOCK"}`（防提示词注入与裁决块字段歧义）。
  - `global_contract_source`：`"control_plane"`（默认，复用控制面新建通用契约 `14-ai-development/prompts/global/session-contract-multi-repo-v1.zh-CN.md`，同步替换 `_owner_approval_stage.py:140` 与 `owner_verdict.py:67` 的单仓硬编码并保留 AMBA 回退）或 `"target_repo"`。
  - 每个 Owner 条目必须包含非空 `role` 与合法相对路径 `prompt_path`（禁止 `..`/绝对路径/符号链接，且在目标仓 `origin/<default_branch>` 中真实存在）。

---

## 5. 控制面模块重构地图（`oahcom/aimba-release-train`）

严守现网全部静态行预算与复杂度棘轮——除 `scripts/ci/config/complexity-budget.json`（`test_release_train_cc_split.py:222-294`：在已合入 `#503` 的 `f35b819d` 基线上 `prod_file_count = 81/81` **零文件余量**、`prod_total_sloc = 44740/44740` **零 SLOC 余量**、`owner_verdict.py = 1737/1737`、`owner_gate_state.py = 1545/1573`，`.rglob("*.py")` 扫描 `scripts/ci/` 全子目录）外，还须严守更严苛的 **现网单文件紧预算上限**（`test_release_train_split_compat.py:15-31,83-86` & `test_release_train_cc_split.py:254-269`）：
- `< 600` 行：`release_train.py` **599/600**（余量 1 行）、`release_train_selection.py` **598/600**（余量 2 行）、`release_train_github.py` **597/600**（余量 3 行）、`release_train_evidence.py` **468/600**；`<= 350` 行：`publish_review_evidence.py` **348/350**（余量 2 行）；
- `< 800` 行：`_pr_owner_gate_dispatch.py` **789/800**（余量 11 行）、`release_train_turbo.py` **795/800**（余量 5 行）、`pr_owner_gate.py` **751/800**；
- `< 1,000` 行：`pr_preflight_cli.py` **983/1000**（余量 17 行）、`release_train_main_sync.py` **913/1000**、`release_train_preflight.py` **326/1000**、`repo_profile.py` **545/1000**（`SLOC 457`，`#503` 合入后的实际精简值；此前草稿 `911/1000` 系 `#503 @ 162d7397` 拆分前过渡值）。

**预算、棘轮与测试卫生硬治理策略**：
1. 目标仓通用 CI 脚本放入独立顶层目录 **`scripts/reusable/`**（不挤占 `scripts/ci/` 控制面配额，另挂 `< 1,000` 行与 CC `<= 25` 静态护栏）；
2. Phase 1A-1（PR `#504`，未合入）已重命名误归类为生产文件的纯测试辅助 **`scripts/ci/pr_preflight_receipt_reuse_helpers.py`**（320 物理行 / **293 SLOC**，实测 0 生产导入、16 测试导入）→ `scripts/ci/_test_pr_preflight_receipt_reuse_helpers.py`（直接释放 **1 个生产文件位 + 293 生产 SLOC**），Phase 1A-2 同步重命名 0 用例 `test_git_gh_helpers_support.py` → `_test_git_gh_helpers_support.py`；
3. 对 1–3 行余量的紧预算文件（`release_train.py`、`release_train_selection.py`、`release_train_github.py`）仅加 1 行委托调用，新增多仓逻辑全部沉入 4 个新子模块（`_repo_profile_v2.py`、`_governance_path_guard.py`、`_single_pr_owner_gate.py`、`_eval_concurrency_pool.py`）；基于 `f35b819d`（`81` 文件），Phase 1A–1C 净增 `+3` 生产文件（`+4` 新模块 `- 1` 归位测试辅助 → **`81 -> 84`**；其中 PR 1A-1 `#504` 为 `81 -> 82`、`44740 -> 44981`），明确作为里程碑 PR 的显式受审项更新 `complexity-budget.json` 总额，但单文件 `< 600`/`< 800`/`< 1,000`、`max_function_cc <= 25`、`max_function_depth <= 5` 绝不放松；
4. `test_release_train_split_compat.py:26-31` 诚实修复方案：删除 `if name == "pr_owner_gate.py": continue` 静默跳过黑客代码，将 `< 600` 校验元组明确收敛为 5 个 `< 600` 模块（保持 6 模块无环 DAG 校验完整），`pr_owner_gate.py`（`f35b819d` 实测 751 行）由 `test_release_train_cc_split.py:259` 的 `< 800` 门禁唯一权威守护。

| 模块 / 新增子模块 | 改造内容与关键契约 |
| :--- | :--- |
| `repo_profile.py` + 新增 `_repo_profile_v2.py` | 拆出 v2 字段校验、`github_auth_mode` / `AIMBA_PRE_REVIEW_ONLY_GH_TOKEN` 校验、`repo_baseline` 校验与跨仓 7 类 `state_isolation` 路径/熔断唯一性校验（保持 `repo_profile.py` 与 `release_train_preflight.py` 均严格 `< 1,000` 行并完整兼容 PR `#503` `sync_pr_compliance`）；解除 `single_pr_squash` 禁 `owner_gate_and_review_evidence`；维持 `FORBIDDEN_AUTO_MERGE_REPOS` 不可配置化红线并支持 `pre_review_only`；新增共享 `resolve_repo_github_token(repo, profile, env)` 供全链路由。 |
| `owner_scope_roster.py` & `pr_preflight_cli.py` & `_pr_owner_gate_dispatch.py` & 新建 `14-ai-development/prompts/global/session-contract-multi-repo-v1.zh-CN.md` | 支持 `schema_version == 3`（不强求 `J`/`K`、严格校验 Owner ID 正则与 `repo` 匹配）；`build_stage1_prior_approvals_block` 动态列出本仓 Stage 1 Owner 集合；新建通用全局契约并替换 `_owner_approval_stage.py:140` 与 `owner_verdict.py:67` 硬编码（保留 AMBA 回退）；`pr_preflight_cli.py:398,872` 非 AMBA 仓禁止默认读控制面 `DEFAULT_CONFIG_PATH`；`_pr_owner_gate_dispatch.py:509,514,524,529`（委托至辅助函数，严守 `_default_run_owner_review` CC 棘轮 `47`）全部改为 `profile.default_branch` 与 `resolve_repo_github_token`。 |
| `_owner_approval_hmac.py` & `test_release_train_sqlite_posix_lock_guard.py` | **保留 `journal_mode=DELETE` + 修复现网裸 `os.open` 漏洞 + 升级 HMAC v2 域分离 + 原子建新表迁移**：① **保持 `journal_mode=DELETE`**（`0644` 文件 + `0755` `root:root` 目录 + `_attestation_write_lock` 写锁 [L254] + `_ATTESTATION_WRITE_LOCK` + `busy_timeout=15000`，确保非 root `ubuntu` 进程经 `pr_preflight_cli.py:331` `open_readonly_sqlite` 安全只读，严禁切 `WAL`；**两项运行期前置不变量**：父目录 `/var/lib/aimba-release-train/owner-attestations` 必须由 `_validate_attestation_path` 强制校验为 `0755 root:root` 且无组/其他用户写权限以消除 `lstat`→`connect`/`chmod` 间 symlink TOCTOU；`UMask=0077` 下若 `root` 写事务遭 `SIGKILL` 留下 `0600 root:root` `-journal` 热日志，非 root `mode=ro` 查询会短暂报 `OperationalError` 直至下一次 `root` 打开自动回滚热日志，且热日志恢复失败时必须停服报错而非继续读取不完整数据）；② **修复现网 `_owner_approval_hmac.py:303` 裸 `os.open(str(att_db))` + `os.close(fd)` POSIX 锁漏洞**（改为在 `_attestation_write_lock` 内以 `os.lstat` 防 symlink 后直接 `sqlite3.connect`，再经 `lstat` 校验后 `os.chmod(att_db, 0o644)`，绝不对 SQLite inode 裸开/关第二 FD），并同步扩展 `test_release_train_sqlite_posix_lock_guard.py:40-66` 覆盖 `*att_db*`/`*attestation*` 且追踪所有传入 `sqlite3.connect`/`open_readonly_sqlite` 的变量；③ **主键语义与原子迁移**：保持 `session_id TEXT PRIMARY KEY NOT NULL` 全局唯一（不弱化为 `(repo, session_id)`），新增 `repo TEXT NOT NULL`、`hmac_version INTEGER NOT NULL DEFAULT 1` 与复合索引 `idx_owner_att_repo_sha_owner_tag(repo, release_sha, owner, approval_tag)`；迁移前原子备份（保留旧数据只读回滚能力）并在 `_attestation_write_lock` + 单一 `BEGIN IMMEDIATE` 事务内执行“建 `owner_approval_attestations_v2` → 回填历史 AMBA 行（`repo='oahcom/AiMemoryBrainArchitecture', hmac_version=1`）→ 校验行数与校验和 → `DROP TRIGGER` / `DROP TABLE` / `RENAME` → 重建 `BEFORE UPDATE`/`BEFORE DELETE` 触发器与索引 → `COMMIT`（失败全量回滚）”；④ 新增有界环境变量 `AIMBA_OWNER_HMAC_V1_AMBA_CUTOFF_ISO`（仅允许 `repo == AMBA` 且 `created_at < cutoff` 读 v1，新写一律 `hmac_version=2` 绑定 `norm_repo`），并将显式非空 `repo: str` 贯通 `maybe_record_owner_approval_attestation_from_dispatch`（L454）→ `record_owner_approval_attestation` / `verify_owner_approval_attestation`；`_OWNER_ID_RE` 放宽为 `^[A-Z][A-Z0-9_]{0,15}$`。 |
| `owner_verdict.py` & `owner_gate_state.py` & `_owner_approval_stage.py` & `release_train_receipt_ledger.py` & `release_train_eleven_questions.py` | 统一使用 `^[A-Z][A-Z0-9_]{0,15}$` Owner ID 识别（新增逻辑沉入子模块确保 `owner_verdict.py <= 1737`、`owner_gate_state.py <= 1573`）；`owner_gate_state.py:247-265`（`is_eligible_release_pr`）按 `profile.merge_strategy.target_branch_pattern` 解耦；`_owner_approval_stage.py:211,230` AMBA 噪音外置至 `profile.review_gate.non_blocking_baseline_noise`；`release_train_eleven_questions.py`（同步去除 L41 `DEFAULT_TARGET_REPO = "oahcom/AiMemoryBrainArchitecture"` 硬编码）及真实 10 消费模块按 `profile.governance_flags.require_eleven_questions` 开关 Owner 审批回复 11 问机检（`release_train_evidence.py` 0 引用不改动）；`verify_owner_session_in_sqlite` 与 `_owner_gate_receipt_reuse.py` 强制传递并比对非空 `repo`；所有尝试占位强制写入 `lease_expires_at` 租约。 |
| `release_train_single_pr.py` + `_release_train_auto_merge.py` + 新增 `_single_pr_owner_gate.py` + 共享 `_governance_path_guard.py` | **主拦截边界双模式闭环**：将共享 `_governance_path_guard.py` 同步挂载在 `_release_train_auto_merge.py:apply_auto_squash_merge_for_action`（L886，`pr_owner_gate.py:589` 调用）与 `release_train_single_pr.py`；按 `profile.governance_flags.auto_squash_merge` 控制自动 Squash（`pre_review_only` 强制禁止）；在 `single_pr_squash` 串联：① `_governance_path_guard.py` 拦截 → ② `AIMBA_REVIEW_EVIDENCE` V2 验签 → ③ 调用 `pr_owner_gate` 执行本仓定制 Owner Stage 1→2 盲审与 Ed25519 回执验证 → ④ 必过 CI 校验 → ⑤ 原子解锁 Squash 合入并重锁 `<default_branch>` → ⑥ 可选 `svc-deploy`（运行前校验剩余周期预算 `>= 360s`，高于单次 `timeout=300s` `release_train_single_pr.py:550` 防止中途 `SIGKILL`）+ 熔断保护。 |
| `release_train.py` & `release_train_locking.py` & `release_train_phase2.py` & `release_train_selection.py` & `release_train_stages.py` & `release_train_main_sync.py` & `release_train_promotion_split.py` & `release_train_convergence_*.py` & `_release_train_promotion_split_helpers.py` | **根治全库 10 处 `load_required_checks()`、`REQUIRED_CHECKS` 默认值与全部 7 模块 `origin/main` 硬编码**：重构 `load_required_checks` 覆盖全部 **10 处**非测试调用点（4 处无参：`release_train_locking.py:212,395`、`release_train_stages.py:75,165`；**6 处**带 `repo_root`：`_release_train_auto_merge.py:751`、`_release_train_turbo_helpers.py:656`、`release_train_locking.py:501` [经 `release_train.py:482` 注入]、`release_train_main_sync.py:830`、`release_train_preflight.py:302`、`release_train_stages.py:228`），`inline_checks` 直接返回 profile 列表（校验期暂拒非 `15368` `app_id` 对齐 `release_train_selection.py:61,137`），移除 `release_train_selection.py:56,96,130,172` 与 `release_train_github.py:580` 的 AMBA 硬编码默认值/回退；统一将 `release_train_locking.py:206,252-253,403,416,498,521`、`release_train_phase2.py:237,451,562,595,599`、`release_train_convergence_evidence.py:133,234,265`、`release_train_convergence_runner.py:441`、`release_train_main_sync.py:803,814,887,890`、`release_train_promotion_split.py:89,380,435` 替换为 `profile.default_branch`；**`CleanupWAL` 按仓隔离**（`_release_train_promotion_split_helpers.py:223-238,321-330,502-559` 强写 `"repo"`、GC 核对仓库身份并落盘 `pending_cleanup_dir`，因 `prune_orphaned_worktrees_and_tmp` CC 棘轮已顶死在 `48` 须抽单行辅助函数）；在 `release_train.py`（599/600，仅加 1 行委托）接入 `--ensure-locks-all` 与 `--run-all-single-pr`（轮转 Round-Robin、单仓 `try/except` 与有界单仓超时隔离、全量汇总非零退出码）。 |
| `chatgpt_eval_dispatch.py` & `release_train_turbo.py` & `release_train_preflight.py` + 新增 `_eval_concurrency_pool.py` | 支持 `baseline_mode == "repo_baseline"` 读取 `/var/lib/so-mcp/repo-baselines/<owner>/<repo>/baseline_digest.json`；`release_train_preflight.py:290-308`（`--ci-contract-check`）保留 AMBA 零参向后兼容断言并新增全量 `load_all_repo_profiles()` Schema 与 7 类 `state_isolation` 唯一性自检；使用 SQLite 租约槽位表 `/var/lib/aimba-release-train/eval_slots.sqlite3`（`WAL + busy_timeout=15000 + BEGIN IMMEDIATE` + FIFO + `lease_expires_at`），其余 `flock` 强制 `O_CLOEXEC` + `close_fds=True`。 |
| `owner_gate_http_trigger.py` & `release_train_pr_gate.py` | **多仓独立 OIDC 触发网关端到端分流与 `pre_review_only` 写抑制**：加载 `repo-profiles/*.json`；新增 `if __name__ == "__main__"` 独立 CLI 入口与 `[aimba-health-v1]` `state=ready` 心跳；按请求 `repo` 动态解析 `attempt_state_file`、`sync_repo_dir` 与 `resolve_repo_github_token`；分流 `OIDC 强校验 -> 查 profile -> 按 target_branch_pattern 校验 is_eligible_release_pr -> pre_review_only 强制使用 AIMBA_PRE_REVIEW_ONLY_GH_TOKEN 且代码级禁用 rerun/remove-label/auto_squash_merge`；OIDC 强绑 pinned 40 位 SHA `job_workflow_ref`、`claims["workflow_ref"]` + `claims["ref"]` 提取 `token_pr`、独立 `aud`、`claims["sha"] == payload.github_sha` 与 PR `head.sha` 分离、落盘 `/var/lib/aimba-release-train/oidc_jti_replay.sqlite3`；接入 `ShutdownSignalGuard`（复用 `AIMBA_OWNER_GATE_HTTP_STOP_GRACE_SECONDS`）+ systemd `KillMode=control-group`。**同步改造 `release_train_pr_gate.py`**：① L254-276 补发 `repo` 与 `github_sha`；② L175-190 移除过时 `GEMINI_REMOTE_VERIFIER_UNSUPPORTED` 硬拒（同步将 `test_release_train_gemini_evidence.py:603` 与 `test_release_train_gemini_receipt_security.py:300` 升级为正向远端 Gemini 验签契约测试）；③ **删除 L201-202 无限自递归死函数 `_attach_supersedes_and_body_sha`**（commit `e227356c` / PR `#414`）。 |
| 跨仓可复用 CI 套件（顶层 `scripts/reusable/` + `.github/workflows/reusable-*.yml`） | 从 AMBA 抽取 6 个通用门禁脚本去硬编码后放入顶层 `scripts/reusable/`（不占 `scripts/ci/` 配额），封装 3 个固定 40 位 SHA 调用的 Reusable Workflows：`reusable-pr-release-gate.yml`、`reusable-owner-gate-oidc.yml`、`reusable-baseline-digest.yml`（全部从 `github.*` 自取，严禁信任 caller `inputs`）。 |

---

## 6. 宿主机运行面与基线同步设计（`oahcom/vm43-ops` + `oahcom/chatgpt-session-ops`）

1. **`opt/provenance-verifier/` 多仓化**（协同 `vm43-ops#124`）：
   - `config.py` 新增 `PROVENANCE_ALLOWED_REPOSITORIES_FILE`（向后兼容旧 `PROVENANCE_ALLOWED_REPOSITORY`）。
   - `server.py:210` 将 `verify_token(...)` 返回的 `claims` 透传至 `verify_provenance(payload, config, claims=claims)`（替换 `provenance.py:891,906,966,981` 的单仓 `config.allowed_repository`）；`oidc.py` 强制校验 `claims["repository"] == payload.repo`、`claims["repository_owner"] == "oahcom"`、独立 `aud`（与 `8794` 隔离）、`workflow_ref` + 固定 40 位 SHA `job_workflow_ref`、`claims["sha"] == payload.github_sha`（与 PR `head.sha` 语义分离）；`systemd/provenance-verifier.service`（现网 `User=so-mcp`、`Group=so-mcp`、`ProtectSystem=strict`）新增 `StateDirectory=provenance-verifier`，**独占落盘 `/var/lib/provenance-verifier/oidc_jti_replay.sqlite3`**（`WAL + busy_timeout=15000 + BEGIN IMMEDIATE` 按 `exp` 清理），严禁跨 UID 读写 `root` 属主的 `/var/lib/aimba-release-train/`，也不污染 `/var/lib/so-mcp/`。
   - **零中断升级顺序**：先合入并发布客户端 `release_train_pr_gate.py`（补发 `repo` + `github_sha`），再部署多仓 `provenance-verifier` 启用严格交叉校验。
2. **精简 5 组核心 Systemd 单元、存量 `ops-manifest.json` 退场清理与 `8794` 零冲突切流（严守 `#353`）**：
   - `opt/aimba-release-train/run_from_main.sh:60-66` 的 `ENTRYPOINT` 白名单显式新增 `owner_gate_http_trigger.py`。
   - **清理 `ops-manifest.json:120` 历史 `retired_files` 冲突**：commit `b38ca0f8`（`#192/#194`）曾将 `/etc/systemd/system/aimba-owner-gate-trigger.service` 列入 `retired_files`；Phase 2 必须将其从 `retired_files` 移除（继续保留 `/opt/owner-gate-trigger/*` 在 `retired_files`，因新独立单元直接经 `run_from_main.sh` 配合 `AIMBA_RELEASE_TRAIN_ENTRYPOINT=owner_gate_http_trigger.py` 执行，不复用旧 `/opt/owner-gate-trigger` 拷贝）。
   - **端口 `127.0.0.1:8794` 零冲突切流与旧单元退场顺序**：
     - **Step A（释放内嵌 `8794`）**：先将现网 `aimba-release-train-turbo.service`（及新模板 `aimba-release-train-turbo@.service`）配置为 `AIMBA_OWNER_GATE_HTTP_TRIGGER_ENABLED=0`（`lib/aimba_turbo_deploy_gate.py:614-625` 会干净跳过内嵌 `8794` 探活）→ 重启 turbo → 以 `ss -tlnp` 验证 `127.0.0.1:8794` 已释放；
     - **Step B（拉起独立 `8794`）**：启用并启动独立 `systemd/aimba-owner-gate-trigger.service`（`User=root`、`UMask=0077`、`ProtectSystem=strict`、`KillMode=control-group`、`TimeoutStopSec=60`、`ReadWritePaths=/var/lib/aimba-release-train /var/lib/so-mcp`，独占落盘 `/var/lib/aimba-release-train/oidc_jti_replay.sqlite3`，`/etc/aimba-owner-gate/env` 注入 `AIMBA_PRE_REVIEW_ONLY_GH_TOKEN`）→ 通过 `svc-deploy` 档位 B 门禁（cgroup 归零 + `[aimba-health-v1]` `state=ready` + `GET 127.0.0.1:8794/healthz == 200`）；`etc/nginx/conf.d/so-mcp-domain.conf` 维持零改动；
     - **Step C（零双跑切换模板与统一单 PR 单元并退场旧单元）**：先停后启将非模板 `aimba-release-train-turbo.service` 切换为 `aimba-release-train-turbo@oahcom__AiMemoryBrainArchitecture.service`（仅 2 大仓 AMBA、`AiMemoryBrain` 使用 `turbo@`），并将 `aimba-release-train-cso.{service,timer}` 切换为统一 `aimba-release-train-single-pr.{service,timer}`；同步在 `ops-manifest.json` 中将上述 3 个旧单元移入 `retired_files`、将 `enabled_timers` 中 `aimba-release-train-cso.timer` 替换为 `aimba-release-train-single-pr.timer` 并更新 `managed_dropin_dirs`，保证 `check-drift.sh` 零漂移；**原子回滚路径**：`/opt/prod-repos/vm43-ops` `git checkout <prev_sha>` + `sudo ./apply.sh` 即可无损恢复旧单元与内嵌 `8794`。
   - **`systemd/aimba-release-train-single-pr.service` 权限承接与防饿死设计**：严格承接 `aimba-release-train-cso.service`（commit `08955b51` / `#181`），**刻意省略 `User=root`** 以保留 `svc-deploy` 探测所需 `CAP_SETUID`，完整保留 `aimba-release-train-cso.service:21` 全部 9 条 `ReadWritePaths`（`/var/lib/aimba-release-train /var/lib/svc-deploy /var/lib/so-mcp /srv/chatgpt-session-ops-source /srv/chatgpt-session-ops /srv/ai-memory-adapter-source /etc/so-mcp -/run/svc-deploy /run/lock`）；将 `TimeoutStartSec` 由 `600` 提升至 `2400`（配合 `AIMBA_SINGLE_PR_CYCLE_BUDGET_SECONDS=1800` 与 `AIMBA_SINGLE_PR_PER_REPO_TIMEOUT_SECONDS=480`），`--run-all-single-pr` 按轮转顺序执行各仓、单仓异常独立隔离、仅当剩余周期预算 `>= 360s` 时才触发 `svc-deploy`（防止中途 `SIGKILL` 留下半部署态）。
   - `systemd/aimba-lock-watchdog.service` 改为 `ExecStart=/opt/aimba-release-train/run_from_main.sh --ensure-locks-all`。
   - 同步更新 `bin/svc-deploy` 白名单与 `lib/aimba_turbo_deploy_gate.py`（双档门禁）。
3. **`bin/aimba-pr-preflight-stamp` 多仓白名单**：
   - `ALLOWED_REPOS` 扩展为受管活跃仓字典，按仓隔离 `sync-repo` 目录、`attempts-<slug>.json` 与 `<owner>/<repo>/baseline_digest.json`，保持 `0400 root:root` 密钥隔离与防 symlink 校验。
4. **多仓基线同步（`chatgpt-session-ops:scripts/sync_repo_baselines.py` + `vm43-ops:etc/so-mcp/repo-baselines.json`）**：
   - 补录 `oahcom/opencode-supervisor`；沿用 `sync_repo_baselines.py:362-378` `_safe_repo_dest` 既有的两级目录规范，原子写入 `/var/lib/so-mcp/repo-baselines/<owner>/<repo>/baseline_digest.json`；SSRF 白名单（`sync_repo_baselines.py:50-51,116`）维持 HTTPS-only + `_NoRedirectHandler`，仅新增固定主机 `api.github.com` 专供只读查询 `head_sha`。

### 6.1 全部运行参数环境变量清单（严格有界、Fail-Closed、复用既有命名）

| 环境变量 | 适用组件 | 默认值 | 合法范围（越界/非法立即 Fail-Closed） | 作用 |
| :--- | :--- | :---: | :---: | :--- |
| `AIMBA_GLOBAL_EVAL_MAX_CONCURRENCY` | 控制面全局 | `3` | 整数 `[1, 8]` | 跨仓共享 Gemini/ChatGPT 评审 SQLite 租约并发槽位表（`/var/lib/aimba-release-train/eval_slots.sqlite3`）上限 |
| `AIMBA_EVAL_SLOT_WAIT_TIMEOUT_SECONDS` | 控制面全局 | `180` | 整数 `[10, 1800]` | 获取全局评审并发槽的最大等待秒数 |
| `AIMBA_OWNER_HMAC_V1_AMBA_CUTOFF_ISO` | `_owner_approval_hmac` | Phase 1B 发布窗口 UTC 时间戳 | 严格 ISO-8601 UTC 字符串 | 历史 AMBA `hmac_version=1` 只读截止时间（超期或非 AMBA 仓一律拒收 v1，新写强制 v2） |
| `AIMBA_PRE_REVIEW_ONLY_GH_TOKEN` | `owner-gate-trigger` / `pre_review_only` 仓 | 无（必填） | 非空、无控制字符、与主 `GH_TOKEN` 字节不等、且经服务端权限探针证实仅 `read + PR comment`（否则 Fail-Closed） | 专供 `github_auth_mode == "readonly_comment_only"`（如 `oahcom/vm43-ops`）的独立 GitHub App/最小权限只读+评论凭据（禁 `contents:write`/`administration:write`/`actions:write`） |
| `AIMBA_OWNER_GATE_HTTP_STOP_GRACE_SECONDS` | `owner-gate-trigger`（复用 `_release_train_turbo_lifecycle.py:41,555`） | `25.0` | 浮点 `[1.0, 120.0]` | OIDC 网关收到 `SIGTERM` 后的在途 worker 排空宽限 |
| `AIMBA_OWNER_GATE_HTTP_MAX_WORKERS` | `owner-gate-trigger` | `4` | 整数 `[1, 16]` | OIDC 网关本地工作线程数 |
| `AIMBA_OWNER_GATE_HTTP_MAX_QUEUE` | `owner-gate-trigger` | `64` | 整数 `[4, 256]` | OIDC 网关内存队列上限（满返回 `429`） |
| `AIMBA_OWNER_GATE_MAX_PRS_PER_CYCLE` | 列车/单 PR 模式 | `2`（高吞吐仓 `10`） | 整数 `[1, 50]` | 单周期最多处理的候选 PR 数 |
| `AIMBA_SINGLE_PR_CYCLE_BUDGET_SECONDS` | `single-pr` 统一巡检器 | `1800` | 整数 `[300, 3600]` | `--run-all-single-pr` 单次总预算（严格低于 `TimeoutStartSec=2400`；剩余 `< 360s` 禁启 `svc-deploy`） |
| `AIMBA_SINGLE_PR_PER_REPO_TIMEOUT_SECONDS` | `single-pr` 统一巡检器 | `480` | 整数 `[60, 1200]` | `--run-all-single-pr` 单个业务仓超时切片（防前仓饿死后仓） |
| `AIMBA_BASELINE_MAX_AGE_SECONDS` | `eval_dispatch` / `turbo` | `3600` | 整数 `[60, 86400]` | 基线摘要最大新鲜度（超龄 Fail-Closed） |
| `AIMBA_CHILD_TERMINATE_GRACE_SECONDS` | `signal_guard` | `3` | 浮点 `[0.5, 30.0]` | 同 UID 子进程组（`PGID`）`SIGTERM` 到 `SIGKILL` 升级宽限（跨 UID / `setsid()` 由 systemd `KillMode=control-group` 兜底） |
| `SVC_DEPLOY_TURBO_TELEMETRY_WAIT_SECONDS` | `vm43-ops:svc-deploy`（复用 `aimba_turbo_deploy_gate.py:8-24`） | `3600` | 整数 `[1, 14400]` | `turbo@*.service` 重启后等待真实 `[aimba-health-v1]` `cycle_ok` 周期日志上限（保留 PR `#199` 3600s 实机经验） |
| `SVC_DEPLOY_HTTP_TRIGGER_READY_WAIT_SECONDS` | `vm43-ops:svc-deploy`（HTTP 守护进程档位） | `60` | 整数 `[10, 300]` | `aimba-owner-gate-trigger.service` 重启后等待旧 cgroup PID 清零 + `[aimba-health-v1]` `state=ready` + `127.0.0.1:8794/healthz` 返回 `200` 上限 |

---

## 7. 反挤牙膏对抗自检（5 维失效边界与内建防护 + 剩余盲区）

| 挑刺维度 | 典型失效/攻击场景 | 第一版内建防护机制 |
| :--- | :--- | :--- |
| **1. 忙态重启与切流** | (a) `aimba-owner-gate-trigger` 或 `turbo@<slug>` 在途被 `svc-deploy` 重启或 `SIGKILL` 遗留永久占位；(b) Phase 2 切独立 `8794` 时与现网 `aimba-release-train-turbo.service:47-52` 端口冲突或被 `ops-manifest.json:120` `retired_files` 自删；(c) 7 仓串行 `single-pr.service` 触发 `TimeoutStartSec` `SIGKILL` 中断 `svc-deploy` | (a) `ShutdownSignalGuard` 停接新请求（`503`）+ 有界排空 + `lease_expires_at` 崩溃自愈 + 按仓 `<lock>.tx.json`；(b) 先移出 `ops-manifest.json:120` `retired_files`，按 Step A（关 turbo 内嵌 `8794` 验释）→ Step B（启独立 `8794` 过档位 B 门禁）→ Step C（停旧启新并退场 3 旧单元）切流，失败 `git checkout + ./apply.sh` 原子回滚；(c) `TimeoutStartSec=2400` + `AIMBA_SINGLE_PR_CYCLE_BUDGET_SECONDS=1800` + 单仓 `480s` 切片 + 轮转公平 + 剩 `< 360s` 禁启 `svc-deploy`。 |
| **2. 并发争用与权限冲突** | (a) `owner_approval_attestations.sqlite3` 切 `WAL` 在 `UMask=0077` 下打断非 root `pr_preflight_cli.py:331` 只读查验；(b) `_owner_approval_hmac.py:303` 裸 `os.open` 在多线程 OIDC 网关下释放同进程 SQLite POSIX 锁；(c) 迁移重建表时破坏 `BEFORE UPDATE/DELETE` 触发器或弱化 `session_id` 全局唯一；(d) 多仓共用 `aimba-sync-repo` 或 `pending-cleanup/` 踩踏/误删 | (a) **保留 `journal_mode=DELETE`**（`0644`/`0755` `root:root` + `_attestation_write_lock`）保障非 root `mode=ro` 只读（前置不变量：`_validate_attestation_path` 强制校验父目录 `0755 root:root` 无组/其他写权限防 symlink TOCTOU；`UMask=0077` 下 `SIGKILL` 残留 `0600 -journal` 热日志期间非 root 查询会短暂报 `OperationalError` 直至下次 `root` 打开自动回滚，恢复失败须停服报错）；(b) 删除 `_owner_approval_hmac.py:303` 裸 `os.open/os.close` 并补强 `test_release_train_sqlite_posix_lock_guard.py:40-66` 消除同源盲区；(c) 保持 `session_id TEXT PRIMARY KEY NOT NULL` + 预备份与回滚路径 + 单一 `BEGIN IMMEDIATE` 原子重建表与不可变触发器 + `AIMBA_OWNER_HMAC_V1_AMBA_CUTOFF_ISO`；(d) SQLite 租约槽 `eval_slots.sqlite3`（`WAL`）+ 每仓隔离 `sync_repo_dir`/`attempt_state_file`/`pending_cleanup_dir` + `CleanupWAL` 强写 `"repo"` 并核对目录归属。 |
| **3. 信号与孙进程** | 4 层跨 UID 进程树（`run_from_main.sh` → `turbo`/`trigger` → `chatgpt_eval_dispatch` 降权 `so-mcp` → `git`/`gh` 孙进程）在非 root 下发 `-pgid` 返回 `EPERM`，或子进程 `setsid()` 脱离 pgid 残留孤儿 | **禁止依赖非 root 用户态 `-pgid` 跨 UID 杀树**：主进程由 systemd 以 `KillMode=control-group` + 有界 `TimeoutStopSec` 内核原子清零整个 cgroup；同 UID 子进程用 `run_cancellable_subprocess` + `close_fds=True` + `O_CLOEXEC` 规范收割；`single-pr.service` 承接 `#181` 省略 `User=root` 并保留 9 条 `ReadWritePaths`。 |
| **4. 被绕过攻击** | (a) `pull_request` 直连仓内 workflow 伪造 OIDC；(b) 缺失 `aud`/`sha`/`jti` 或跨 UID 共享 `jti` 触发 `EROFS/EACCES`；(c) PR 修改 `release-owners.json` / `required_ci` / `.github/workflows/**` 自削弱门禁；(d) 仅靠软开关或字节不等 Token 防护 `vm43-ops`（另一枚宽权限 PAT 可绕过）或 `pre_review_only` 路径仍调用写操作；(e) 自定义 Owner ID 注入提示词/裁决块 | (a)(b) 彻底移除直连回退，强制 40 位 SHA `job_workflow_ref`（禁信 caller `inputs`）、`workflow_ref`/`ref` 提取 `token_pr`、独立 `aud`、`claims["sha"] == payload.github_sha` 与 PR `head.sha` 分离、`jti` 按 UID 物理分库（8794 `root` vs 8793 `StateDirectory=provenance-verifier`）；(c) 共享 `_governance_path_guard.py` 挂入 `_release_train_auto_merge.py` + `release_train_selection.py` + `release_train_single_pr.py`，放行管理员人工 Approve 后的日分支晋升；(d) “代码 + GitHub 发行端 + 宿主机”三重零写防御：`github_auth_mode="readonly_comment_only"` + 独立 GitHub App 最小权限 `AIMBA_PRE_REVIEW_ONLY_GH_TOKEN` + 启动/部署前权限探针断言（拒绝含 `push`/`admin`/`contents:write`/`administration:write`/`actions:write` 凭据）+ 代码级禁用所有写副作用；(e) Owner ID 严格 `^[A-Z][A-Z0-9_]{0,15}$` 且禁保留词。 |
| **5. 控制面自举死锁** | `oahcom/aimba-release-train` 开启自身 `enabled: true` 后，某次合入破坏核心启动链路导致无法借列车修复 | 核心 `scripts/ci/release_train*.py` / `repo_profile.py` 命中 `protected_governance_paths` 禁无人值守自动合入；合入前必过 `ci-contract-check` + 全量 pytest；`run_from_main.sh` 保留最近 6 个不可变历史快照并固化人工回切 SOP。 |

### 7.1 直说剩余盲区（必须显式跟踪，不可静默忽略）
1. **GitHub Admin Token 权限盲区**：本机当前 `oahcom0831-design` Token 无 `oahcom/*` 仓库 Admin 权限，既无法读取现有各仓分支保护实际配置，也无法访问私有仓 `oahcom/rmc-sandbox-connector`；落地批量分支保护与核验 `rmc-sandbox-connector` 必须由 `oahcom` 主账号授权最小权限 Token 执行。
2. **10 仓并发实机资源与 LLM 额度曲线盲区**：当前尚未在 `vm-43-ubuntu` 实测 10 仓并行下的内存峰值与 Gemini/ChatGPT 5h/周额度消耗速率；必须采用“4 样板仓（2 `daily_batch_ff` + 2 `single_pr_squash`）→ 分批 2–3 仓”灰度放量，并依据实测调整 `AIMBA_GLOBAL_EVAL_MAX_CONCURRENCY`。
3. **目标仓历史在途 PR 与多分支漂移**：`chatgpt-session-ops`（实测 4 个在途 PR：`#710`/`#709`/`#702`/`#529`）、`auto-swicth-ip`（`main` vs `stable/20261130` vs `vm43/specialized-asip-20261201`）、`9router`（`main` vs `master-oa`/`stable/20261130`）存在历史分支与在途 PR 债，需在单仓纳管前单独清理收敛。
4. **Reusable Workflow 跨仓 OIDC JWT 实测抓包**：GitHub Actions 在公开/私有仓 `pull_request` 事件下调用外部公开仓 Reusable Workflow 时，`workflow_ref` 与 `job_workflow_ref` 的精确运行时值必须在阶段 2 首个样板仓用真实 GitHub Actions Run 抓包实证一次，不得仅靠本地单测 mock JWT 宣称闭环。

---

## 8. 强制自动化门禁契约（CI 必跑单测 + 部署后自动断言）

### 8.1 CI 必跑单测规范（禁纯 mock，不通过禁止合入）
1. **同 UID 真实子进程/孙进程树 `SIGTERM` 回收与 SQLite 租约槽位释放单测**：真实 `subprocess.Popen` 启动 `owner_gate_http_trigger` / 多仓调度进程并派生同 UID 睡眠孙进程，发送真实 `SIGTERM`，断言主进程与全部同 UID 孙进程（`PGID`）在宽限内彻底退出、无僵尸进程、尝试状态占位与 SQLite 租约并发槽（`eval_slots.sqlite3`）完整释放（跨 UID / `setsid()` 生产树由 systemd `KillMode=control-group` + §8.2 cgroup PID 归零断言验收）。
2. **忙态中断重启续跑与单 PR 轮转故障隔离单测**：在持锁/处理中注入 `SIGTERM` 后重启新进程，断言 Phase 2 检查点恢复或尝试状态幂等续跑无重复派发；验证 `--run-all-single-pr` 单仓异常隔离、轮转防饿死及剩余预算 `< 360s` 时拒启 `svc-deploy`。
3. **多仓并发 `run_from_main.sh` 快照隔离与 `owner_approval_attestations` 跨 UID 只读/原子迁移单测**：并发起 4 个真实子进程同时同步并执行不同 `--repo`；真实 SQLite 测试验证 `journal_mode=DELETE` 下 `mode=ro` 只读查询成功、原子重建表后 `session_id` 全局唯一与 `BEFORE UPDATE/DELETE` 触发器完整保留、以及 `AIMBA_OWNER_HMAC_V1_AMBA_CUTOFF_ISO` 边界生效。
4. **跨仓安全负例与多仓分流单测**：① 同 `release_sha` 不同 `repo` 的 HMAC v2 跨仓重放必须被拒；② OIDC Token `repository != payload.repo`、`workflow_ref`/`ref` 与 `payload.pr_number` 不一致、非固定 40 位 SHA `job_workflow_ref`、`claims["sha"] != payload.github_sha` 或按 UID 分库 SQLite `jti` 重放（含跨重启）必须返回 `403`；③ `load_required_checks` 全库 **10 处** 调用点（含 `release_train_locking.py:501`）与 **7 个** `default_branch` 替换模块（含 `release_train_locking.py:206,252-253,403,416,498,521`、`release_train_phase2.py:237,451,562,595,599`、`release_train_main_sync.py:803,814,887,890`）禁止回退 AMBA/硬编码 `main`；④ `oahcom/vm43-ops` 开启 `enabled: true`/`watchdog_enabled: true`/`auto_squash_merge: true`、`github_auth_mode != "readonly_comment_only"`、`AIMBA_PRE_REVIEW_ONLY_GH_TOKEN` 缺失/含控制字符/等于主 `GH_TOKEN`、**或注入权限过宽的独立只读槽位 Token（含 `push`/`admin`/`contents:write`/`administration:write`/`actions:write`）**、或 `pre_review_only` 路径调用写副作用均必须 Fail-Closed 拒绝；⑤ `_governance_path_guard.py` 跨 3 入口拒自动合入 + 正向放行管理员人工 Approve 日分支晋升；⑥ `owner_gate_http_trigger.py` 路由 `single_pr_squash`/`pre_review_only` 至本仓 `attempt_state_file`/`sync_repo_dir`；⑦ `CleanupWAL` 跨仓 GC 隔离；⑧ `test_release_train_gemini_evidence.py:603` 与 `test_release_train_gemini_receipt_security.py:300` 升级为正向远端 Gemini 验签测试。
5. **强化静态护栏**：① 补强后的 `test_release_train_sqlite_posix_lock_guard.py:40-66`（覆盖 `*att_db*` 与全部 `sqlite3.connect`/`open_readonly_sqlite` 实参）；② 诚实收口后的 `test_release_train_split_compat.py`（零静默 `continue`）+ `test_release_train_cc_split.py`（`< 600`/`< 800`/`< 1,000` 与 `complexity-budget.json` 棘轮）；③ 扩展后的 `release_train_preflight.py:290-308` `--ci-contract-check`。

### 8.2 发布脚本自动断言规范（写入 `vm43-ops:bin/svc-deploy` 与 `lib/aimba_turbo_deploy_gate.py`，不通过直接非零退出）
按守护进程类型实施 **两档严格自动化断言**（复用既有 `SVC_DEPLOY_TURBO_*` 白名单，任一步失败直接非零退出阻断发布）：
- **档位 A（`aimba-release-train-turbo@*.service`，沿用 `lib/aimba_turbo_deploy_gate.py:8-24,590-625` 既有契约）**：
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
| 6 | `oahcom/vm43-ops`（私有） | L2 / 5 位（`A` Chief、`B` systemd/svc-deploy、`I` sudoers/provenance/nginx 安全、`J` 编排/监控、`K` 测试与简洁性） | **仅只读预审（`pre_review_only: true` + `readonly_comment_only`，严禁自动合入）** | `systemd/`/`bin/svc-*`/`opt/aimba-release-train/` → `B`；`sudoers.d/`/`opt/provenance-verifier/`/`etc/nginx/` → `I`；`tests/`/`.github/` → `K` | 已有 2 强 CI；补 5 套安全提示词 + 独立只读 Token + 私有仓 OIDC 联调 |
| 7 | `oahcom/auto-swicth-ip` | L2 / 4 位（`A` Chief、`B` `asip/` 调度状态机、`C` `deploy/` 编排、`K` 安全脱敏/测试与简洁性） | `single_pr_squash` + Owner Gate | `asip/` → `B`；`deploy/` → `C`；`asip/redact.py`/`tests/`/`.github/` → `K` | **先补基础 PR pytest/lint CI** + 收敛多分支漂移 |
| 8 | `oahcom/9router` | L2 / 4 位（`A` Chief、`B` `open-sse/`+`src/proxy.js`、`C` `src/app/`+`cli/`、`K` 安全鉴权/构建测试与简洁性） | `single_pr_squash` + Owner Gate | `open-sse/`/`src/proxy.js`/`src/sse/` → `B`；`src/app/`/`cli/`/`bin/` → `C`；`src/dashboardGuard.js`/`tests/`/`.github/` → `K` | **先补 PR lint/test/build CI** + 收敛 `main`/`master-oa` 漂移 |
| 9 | `oahcom/mc-decision-knowledge` | L1 / 3 位（`A` Chief、`B` `knowledge/`/`schemas/`/`prompts/`、`K` `scripts/`/CI/简洁性） | `single_pr_squash` + Owner Gate | `knowledge/`/`schemas/`/`prompts/`/`sources/` → `B`；`scripts/`/`.github/` → `K` | **先补 Schema 校验 + pytest CI** |
| 10 | `oahcom/opencode-supervisor`（私有） | L1 / 3 位（`A` Chief、`B` 督导核心逻辑、`K` 安全/测试与简洁性） | `single_pr_squash` + Owner Gate | 核心源码与 `prompts/` → `B`；`tests/`/`.github/` → `K` | **从零补 `.ai/BASELINE_PROMPT.md` + pytest CI** + 私有仓授权 |
| 观察 1 | `oahcom/MCP-SuperAssistant-G` | L1 / 3 位（如纳管） | `single_pr_squash` + Owner Gate | `chrome-extension/`/`packages/` → `B`；`scripts/gemini-bridge/`/`.github/` → `K` | 适配默认分支 `custom` + 补 `.ai/BASELINE_PROMPT.md` |
| 观察 2 | `oahcom/rmc-sandbox-connector` | L1 / 3 位（待主账号核权） | `single_pr_squash` + Owner Gate | 连接与保活脚本 → `B`；测试/CI → `K` | 需 `oahcom` 主账号确认活跃度与权限 |

---

## 10. 分阶段实施拆解与 PR 切分顺序

- **与已合入/在途 PR 依赖协调**：原在途 PR `#491/#493/#494/#498` 整合后的 **`aimba-release-train#503` 已于 `2026-12-27T06:02:37Z` 合入 `main`（`f35b819d3cfabe722872ea9a50a90e3f9d07e6d3`）**，合入后实测 `repo_profile.py` **`545/1000`（`SLOC 457`）**、`complexity-budget.json` **`prod_file_count = 81/81`、`prod_total_sloc = 44740/44740`（零余量）**；现仅余 `oahcom/vm43-ops#201`（OPEN，deploy-gates 有界超时）待协调放行，Phase 1A 已拆分为 **PR 1A-1（PR `#504`，未合入，底座）+ PR 1A-2（接线）**。
- **Phase 1（控制面底座，拆分 PR 1A-1 + 1A-2 + 1B–1E，共 6 个原子 PR）**：
  - PR 1A-1（已开 PR `#504`，未合入）：`_repo_profile_v2.py` + `_governance_path_guard.py` + `owner_scope_roster` Schema v3 + `14-ai-development/prompts/global/session-contract-multi-repo-v1.zh-CN.md` + 诚实收口 `test_release_train_split_compat.py:26-31`（移除静默 `continue`）+ 重命名 `pr_preflight_receipt_reuse_helpers.py` → `_test_pr_preflight_receipt_reuse_helpers.py`（释放 1 生产文件与 **293 SLOC**）+ 更新 `complexity-budget.json` 至 **`82 / 44981`** + 真实 Git / symlink / UTF-8 路径负例测试；
  - PR 1A-2（接线）：`repo_profile.py`（545/1000，保留 `#503` `sync_pr_compliance` 兼容）接入 `_repo_profile_v2.py` + 替换 `_owner_approval_stage.py:140`/`owner_verdict.py:67` 全局契约 + 根治全库 **10 处** `load_required_checks()`、`REQUIRED_CHECKS` 默认值与 **7 个** `origin/main` 模块（`pr_preflight_cli.py`、`_pr_owner_gate_dispatch.py:509,514,524,529`、`release_train_locking.py:206,252-253,403,416,498,501,521`、`release_train_phase2.py:237,451,562,595,599`、`release_train_convergence_*.py`、`release_train_main_sync.py:803,814,830,887,890`、`release_train_promotion_split.py:89,380,435`）+ `CleanupWAL` 按仓隔离 + 扩展 `release_train_preflight.py:290-308` `--ci-contract-check` + 重命名 `test_git_gh_helpers_support.py` → `_test_git_gh_helpers_support.py` + 收敛 3 处重复 Track B env 断言 + `AIMBA_PRE_REVIEW_ONLY_GH_TOKEN` 最小权限探针断言与过宽权限负例测试；
  - PR 1B：`_owner_approval_hmac.py`（保留 `journal_mode=DELETE`、父目录 `0755 root:root` 防 TOCTOU 校验 + 热日志自愈边界单测、修复 L303 裸 `os.open` POSIX 锁漏洞、补强 `test_release_train_sqlite_posix_lock_guard.py:40-66`、保持 `session_id` 主键唯一 + 单一 `BEGIN IMMEDIATE` 原子重建表与触发器 + `AIMBA_OWNER_HMAC_V1_AMBA_CUTOFF_ISO` + L454 `repo` 传参链 + HMAC v2 域分离）+ `owner_verdict` / `_owner_approval_stage` / `receipt_ledger` / `release_train_eleven_questions`（含 L41 `DEFAULT_TARGET_REPO` 去硬编码）去 `A–K`、AMBA 噪音外置与真实 10 消费模块 `require_eleven_questions` 开关对接（零余量老文件不增行）；
  - PR 1C：`_single_pr_owner_gate.py` + `release_train_single_pr.py` 接入完整 Owner Gate（复用 `_governance_path_guard.py` + `svc-deploy` 剩余预算 `>= 360s` 护栏）+ `_eval_concurrency_pool.py` SQLite 租约并发槽位表（`eval_slots.sqlite3`）+ 多仓 `repo_baseline` 摘要适配（`<owner>/<repo>/baseline_digest.json`）；
  - PR 1D：`owner_gate_http_trigger.py` 多仓独立 CLI 入口 + `[aimba-health-v1]` `state=ready` + `is_eligible_release_pr` 按 `target_branch_pattern` 解耦 + 按仓动态路由 `attempt_state_file`/`sync_repo_dir`/`AIMBA_PRE_REVIEW_ONLY_GH_TOKEN` + `pre_review_only` 写副作用抑制 + OIDC 强绑定（`workflow_ref`/`ref` 提取 `token_pr`、`claims["sha"] == payload.github_sha` 与 PR `head.sha` 分离、SQLite `oidc_jti_replay.sqlite3`）+ `release_train_pr_gate.py` 补发 `repo`/`github_sha`、对齐 Gemini 回执（同步升级 `test_release_train_gemini_evidence.py:603` 与 `test_release_train_gemini_receipt_security.py:300`）并删除 L201-202 无限递归死函数 + 同 UID `SIGTERM` 真实子进程回收单测 + `release_train.py` 1 行委托接入 `--ensure-locks-all` 与 `--run-all-single-pr`（轮转防饿死 + 单仓故障与超时隔离）；
  - PR 1E：顶层 `scripts/reusable/` 通用 CI 脚本（不占 `scripts/ci/` 配额）与 3 个 GitHub Reusable Workflows（40 位 SHA 固定，全部参数从 `github.*` 自取）。
- **Phase 2（宿主机运行面 + 4 样板仓，联动 `oahcom/vm43-ops#205`）**：
  - 按零中断顺序：先发布 Phase 1D 客户端 `release_train_pr_gate.py`，再在 `vm43-ops` 部署多仓 `provenance-verifier`（`server.py:210` 透传 `claims` + `StateDirectory=provenance-verifier`）、更新 `run_from_main.sh:60-66` 白名单加入 `owner_gate_http_trigger.py`、从 `ops-manifest.json:120` `retired_files` 移除 `/etc/systemd/system/aimba-owner-gate-trigger.service` 并按 Step A→B→C 零冲突切流 `8794` 且退场 `aimba-release-train-cso.{service,timer}` 与非模板 `aimba-release-train-turbo.service`、上线独立 `aimba-owner-gate-trigger.service`（注入独立 GitHub App 最小权限 `AIMBA_PRE_REVIEW_ONLY_GH_TOKEN`）+ `aimba-release-train-turbo@.service`（仅 2 大仓）+ 1 套统一 `aimba-release-train-single-pr.service/.timer`（承接 `#181` 省略 `User=root`、保留 9 条 `ReadWritePaths`、`TimeoutStartSec=2400`）+ `aimba-lock-watchdog.service`（`--ensure-locks-all`）、`aimba-pr-preflight-stamp` 多仓化、`svc-deploy` 双档自动断言；
  - `chatgpt-session-ops` 升级 `sync_repo_baselines.py`（沿用 `<owner>/<repo>/baseline_digest.json` + SSRF 白名单新增固定主机 `api.github.com`）；
  - 4 样板仓上线并实测（双轨验证）：`AiMemoryBrainArchitecture`（切 v2，`daily_batch_ff`）、`aimba-release-train`（`single_pr_squash` + Owner Gate + 自举验证）、`chatgpt-session-ops`（`single_pr_squash` + Owner Gate + 部署熔断）、`AiMemoryBrain`（第 2 个 `daily_batch_ff` Turbo 仓）。
- **Phase 3（剩余 6 核心活跃仓：5 业务仓 + `vm43-ops` 只读预审，合计 4 + 6 = 10 核心活跃仓）**：
  - 批次 1（已有 CI）：`ai-memory-adapter`、`vm43-ops`（`pre_review_only: true` + `readonly_comment_only`）；
  - 批次 2（补 CI + 上线）：`auto-swicth-ip`、`9router`、`mc-decision-knowledge`、`opencode-supervisor`；
  - 统一更新 `docs/RELEASE_TRAIN_MANUAL.{zh-CN,en}.md` 与 `vm43-ops/docs/OPS_GUIDE.md`。

### 10.1 阶段交付与证据状态矩阵（严禁将设计或 PR 全绿误读为线上已落地）

| 阶段 / 载体 | `PROPOSED` | `IMPLEMENTED` | `VERIFIED` | `REVIEWED` | `ACCEPTED` | `MERGED` | 线上运行态影响 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| Phase 0 架构设计（PR `#500` v2.0，本文件，已 rebase 至 `main@2db16b38`） | 是 | 否（纯文档） | 文档 CI `pytest`（随 HEAD 刷新） | 本机 Pro Gemini `39f5ee1421d9b788` `CONDITIONAL_GO`（已闭环 `P2-1`/`P2-2`）；历史 R2 ChatGPT `REJECT` 未真跨厂商重闭环 | 否 | 否（`OPEN`） | 零变更 |
| 控制面栈 `#504`（`dcc0a642`）→ `#506`（`e1b16814`）→ `#507`（`da453289`）→ `#510`（`a9682ee4`）→ `#512`（`cfb82e9d`）→ `#522`（`b131ee10`）→ `#526`（`f489ad6f`）→ `#528`（`8e47d3a0`）→ `#532`（`d717058b`）（全部基于 `main@2db16b38`，`85` 文件 / `50404` SLOC） | 是 | 是（【PR 未合入】） | 本地 WSL 预算全绿；远端 CI 复验 | 本机 Pro Gemini `39f5ee1421d9b788` 独立复核 `0 BLOCKER / 0 P0 / 0 P1` | 否 | 否（0/9 合入） | 零变更（`vm-43-ubuntu` PID `3372709` 仍跑旧单租户快照 `f35b819d`） |
| `oahcom/vm43-ops` `#213`（`06fb75ac`，纯 `.ai/owners/**` 已合并）；`#208`（`cfec6760`）→ `#215`（`f1f525b9`）→ `#218`（`15f89fdf`）（已 rebase 至 `06fb75ac`，闭环 `P2-2`） | 是 | 是（`#213` 已合并；`#208/#215/#218`【PR 未合入】） | WSL 全绿 + 远端 CI 复验（`test` / `shell-tests`） | 已闭环 `P0-1`（`ExecStartPre` 最终合并环境强校验）与 `P2-2` | 否 | 1/4 已合并（`#208/#215/#218` 人工审批 + `root` 部署） | 零变更 |
| `oahcom/chatgpt-session-ops#722`（`96c26009`，已 rebase 至 `769f6db8`） | 是 | 是（【PR 未合入】） | 远端 CI `19/19 SUCCESS` | 本机 Pro Gemini 独立复核通过；受 Ruleset `#27825774` 阻塞待管理员合入 | 否 | 否（`OPEN`） | 零变更 |
| 绿灯卫星仓（`mc-decision-knowledge#3` `3a36f76e`、`opencode-supervisor#7` `1db1927b`、`ai-memory-adapter#189` `dadff0a3`） | 是 | 是（**已合并**） | 全部远端 CI `SUCCESS` | Schema v3 + `.ai/owners/*.md` 已合入各仓 `main` | 是 | **是（3/3 `MERGED`）** | 零变更（控制面尚未上线） |
| 红灯卫星仓（`9router#9` `763df8f4`、`auto-swicth-ip#10` `221e0461`、`AiMemoryBrain#62` `4d631016`） | 是 | 是（【PR 未合入】） | **诚实红灯 `UNSTABLE`**（`vitest-baseline` / `pytest-groups` / 4 项 Rust 门禁；控制面 `#532` 保持 `enabled: false`） | 关联分诊 `#10`/`#11`/`#57`/`#58`，禁弱化基线 | 否 | 否（`OPEN`） | 零变更 |
| 生产部署验收（OIDC 抓包、多 UID SQLite、`SIGKILL`、忙态重启 cgroup 清零、真实多仓周期日志） | 是 | 否 | **`NOT RUN`（`BLOCKER-3`）** | 否 | 否 | 否 | 零变更（0% 上线） |
| 总需求 Issue `#496` 整体交付 | 是 | 部分（代码 PR 已开未合入） | `NOT RUN`（缺合入、`BLOCKER-2` 管理员锁 `main` 与 `BLOCKER-3` 实机闭环） | 否 | 否 | 否（`OPEN`） | 零变更 |

---

## 11. 独立对抗审稿记录与多轮一致性闭环复盘

### 11.1 本地 Gemini 独立对抗审稿记录与修订追踪

- **审稿通道与账号**：本地电脑 Gemini Bridge（`127.0.0.1:3399`，`account=mo85500628@gmail.com`，`host=local`，`model=Neon`，`mode=task`，未占用 `nhong`/108 账号，会话 URL：`https://gemini.google.com/app/dd2c3801c7cc47b8`）。
- **初始裁决**：`REVISE_BEFORE_IMPL`（共提出 5 项 P0、3 项 P1、3 项 P2）。
- **逐条吸收与技术裁定**：
  1. **P0-1（OIDC 直连回退击穿 + 缺 `sha`/`aud`/`jti`）**：**完全吸收**——彻底移除 `pull_request` 直连仓内 workflow 回退，强制 pinned 40 位 SHA Reusable Workflow + 独立 `aud` + `claims["sha"]` + `jti` 防重放 + Reusable Workflow 内部禁信 caller `inputs`（全部从 `github.*` 自取）。
  2. **P0-2（跨 UID `-pgid` 杀树失效 + `flock` FD 继承泄漏）**：**完全吸收**——明确不依赖非 root `-pgid` 跨 UID 杀树，由 systemd `KillMode=control-group` 内核原子清零；全局并发池改为 SQLite 租约槽位表（`/var/lib/aimba-release-train/eval_slots.sqlite3`），所有剩余 `flock` FD 强制 `O_CLOEXEC` + `close_fds=True`。
  3. **P0-3（SQLite 仅加 `repo` 列未重建索引 + `SIGKILL` 遗留永久脏占位）**：**完全吸收**——采用建新表迁移增加 `repo` 列、复合索引与 `hmac_version` 列；所有尝试占位与并发槽强制携带 `lease_expires_at` 租约，遇 `SIGKILL` 自动过期回收。
  4. **P0-4（`vm43-ops` 仅软开关防合入击穿单向信任链）**：**完全吸收**——增加凭据层物理硬隔离，列车主 Token 对 `vm43-ops` 严禁写/管理权限，只读预审使用独立最小权限 Token。
  5. **P0-5（目标仓 `release-owners.json` / `required_ci` 单 PR 自削弱门禁）**：**完全吸收**——增加不可绕过的 `protected_governance_paths` 自动合入拦截器（含控制面自身核心调度脚本），必须人工 Approve + `CODEOWNERS` 硬锁。
  6. **P1-1 & P2-1（23+ systemd 单元过度设计 & `svc-deploy` 级联超时）**：**完全吸收**——7 个单 PR 仓裁掉独立常驻守护进程与独立 timer，合并为 1 套统一 `aimba-release-train-single-pr.timer` + 事件驱动 OIDC 网关；`svc-deploy` 周期断言仅针对当前部署目标单元且不抢占 LLM 槽位。
  7. **P1-2（公开仓可见性与 `repo-baselines` 目录边界说明）**：**明确技术裁定**——`aimba-release-train` 当前线上已是公开仓，各私有仓的定制提示词与拓扑存于各自私有仓 `origin/main`；`/var/lib/so-mcp/repo-baselines` 为既有 `vm43-ops` 线上只读同步目录（零业务控制面 SQLite 表），沿用只读复用避免违反 `#353`。

### 11.2 独立冷启动子代理审查与 v1.2 一致性闭环复盘

- **审查发现**：第一轮独立冷启动审查子代理实测查出 6 项 v1.1 文档内部及跨 Issue 未同步修订矛盾 + 2 处失实 `vm43-ops` 源码行号（`opt/provenance-verifier/config.py:14,41-42` 与 `bin/aimba-pr-preflight-stamp:65,68,75,103,604`）+ 1 项全库既有测试弱化（`test_release_train_split_compat.py:26-31` 于 commit `51ddf70` 静默跳过 `pr_owner_gate.py`）。v1.2 全部闭环并建立全文与跨 Issue 关键词一致性扫描机制。

### 11.3 第二轮独立冷启动子代理复审与 v1.3 细部封口

- **复审结论与新发现**：第二轮独立冷启动审查子代理复核 21 处跨仓行号与 CI Run `51951563024`（`1772+42 passed, 926 subtests, skipped=0`），并新挖出 2 项 P1（`_governance_path_guard.py` 覆盖 `daily_batch_ff`、pinned 40 位 SHA Reusable Workflow 下 `workflow_ref`/`ref` 提取 `token_pr` 与 `claims["sha"]` vs `head.sha` 分离）与 3 项 P2（`jti` 持久化 SQLite、补齐 CSO 全部 9 项必过 CI、协同原 `#493`（现整合入 PR `#503`）`sync_pr_compliance`）。v1.3 全部闭环。

### 11.4 第三轮独立冷启动子代理复审与 v1.4 源码级链路封口

- **复审结论与新发现**：第三轮独立冷启动审查子代理复核 21 处跨仓行号与 CI Run `51953267937`（`1772+42 passed, 926 subtests, skipped=0`），新挖出 3 项 P1（`provenance-verifier.service` `User=so-mcp` + `ProtectSystem=strict` 必须经 `StateDirectory=provenance-verifier` 物理分库 `oidc_jti_replay.sqlite3`、`_governance_path_guard.py` 主拦截边界挂入 `_release_train_auto_merge.py` + `release_train_selection.py` + `release_train_single_pr.py` 且放行管理员人工 Approve 日分支晋升、全库 4 处无参 `load_required_checks()`）。v1.4 全部闭环。

### 11.5 第四轮独立冷启动子代理跨三仓全链路审计与 v1.5 端到端封口

- **审计发现与源码复核**：第四轮独立冷启动审查子代理沿 3 仓端到端调用链穿透源码，新挖出 2 项 P0（`owner_gate_state.py:253-265` 硬校验 `RELEASE_BRANCH_RE` + 共用 `aimba-sync-repo` / `attempt_state_path` + `run_from_main.sh:60-66` 入口白名单；`CleanupWAL` 缺 `"repo"` 且共享 `pending-cleanup/`）+ 5 项 P1（全库 9 处 `load_required_checks()`、`release_train_pr_gate.py` ↔ `provenance-verifier/server.py:210` 契约与删除 L201-202 无限递归死函数、复用既有 `AIMBA_OWNER_GATE_HTTP_STOP_GRACE_SECONDS` 与 `SVC_DEPLOY_TURBO_*` 3600s + HTTP 守护进程档位、`complexity-budget.json` 棘轮与 `scripts/reusable/`、`sync_repo_baselines.py` 两级目录与 `api.github.com` SSRF 白名单）+ 2 项 P2（rebase 至 `8308cd86`、CSO 4 在途 PR、Glossary 与 3 项测试卫生）。v1.5 全部闭环。

### 11.6 第五轮独立冷启动子代理穿透审计与 v1.6 彻底封口

- **审计发现与源码复核**：第五轮独立冷启动审查子代理（在 PR `#500` v1.5 CI Run `51958880343` 全绿 `1777+42 passed, skipped=0` 后）穿透三仓源码、systemd 清单历史提交、全部 143 个测试文件与单文件行预算测试，确认 52/53 处引用精确吻合的同时新挖出 **2 项 P0 + 5 项 P1 + 3 项 P2** 真实雷区与缺口（均经规划阶段逐行实测复核并在 v1.6 一次性闭环）：
  1. **P0-1（`_owner_approval_hmac.py` 切 `WAL` 毁非 root 读 + 现网 L303 裸 `os.open` 漏洞被 AST 护栏漏网）**：追溯 commit `9ba9c44`（PR `#440`），确认 `owner_approval_attestations.sqlite3` 刻意使用 `journal_mode=DELETE` 以支持非 root `ubuntu` 进程经 `pr_preflight_cli.py:331` `mode=ro` 只读，同时其 L303 裸 `os.open(str(att_db))` + `os.close` 因变量名 `att_db` 逃逸 `test_release_train_sqlite_posix_lock_guard.py:40-66`。v1.6 明确保留 `DELETE`、修复 L303、补强 AST 护栏（覆盖 `*att_db*` 与全部 `sqlite3.connect`/`open_readonly_sqlite` 实参）、保持 `session_id` 全局唯一主键 + 单一 `BEGIN IMMEDIATE` 原子重建表与触发器 + 显式 `AIMBA_OWNER_HMAC_V1_AMBA_CUTOFF_ISO` + L454 `repo` 传参链。
  2. **P0-2（`vm43-ops:ops-manifest.json:120` `retired_files` 冲突、`8794` 切流、`cso`/`turbo` 退场与 `#181` 权限/超时盲区）**：追溯 commit `b38ca0f8`（`#192/#194`）与 `08955b51`（`#181`），v1.6 固化从 `retired_files` 移除 `/etc/systemd/system/aimba-owner-gate-trigger.service`、Step A→B→C 零冲突切流 `8794` 并退场 3 旧单元、以及 `aimba-release-train-single-pr.service` 省略 `User=root` + 保留 9 条 `ReadWritePaths` + `TimeoutStartSec=2400` + 轮转单仓隔离与剩 `< 360s` 禁启 `svc-deploy`。
  3. **P1-1~P1-5**：补齐 `github_auth_mode="readonly_comment_only"` + `AIMBA_PRE_REVIEW_ONLY_GH_TOKEN` + `resolve_repo_github_token` 及 `pre_review_only` 写副作用禁用；补齐 `test_release_train_split_compat.py` / `test_release_train_cc_split.py` 全部紧预算单文件上限（`599/600`、`598/600`、`797/800`、`699/800`）、诚实收口 `test_release_train_split_compat.py:26-31` 并重命名误分类 `pr_preflight_receipt_reuse_helpers.py` 释放 1 生产文件与 ~280 SLOC；纠正 `§1.3`/`§4.1` `require_eleven_questions` 语义为“Owner 审批回复 11 问机检”并删除无消费者的 `bilingual_sync_required`；补全全部 6 处 `origin/main` 硬编码、新建全局多仓契约替换 `_owner_approval_stage.py:140`/`owner_verdict.py:67`、清除 `REQUIRED_CHECKS` 默认值、保留并扩展 `--ci-contract-check`、同步更新 2 处过时 Gemini 负例测试。
  4. **P2**：修正 `release_train_main_sync.py:884 -> 879`；修正 D1 `29` 可见仓 + `1` 不可见私有仓 = `30` 仓口径；补齐 `en.md` 与 `zh-CN.md` 严格 1:1 信息对等（含 `§4.1` 完整 JSON 示例、`§7` 5 维表格、`§9` 路径路由骨架列），并建立提交前全量 `file:line` 自动化校验脚本。

### 11.7 第一轮三方六维度独立冷启动审查与 v1.7 封口

- **席位与诚实边界披露**：在 PR `#500` v1.6（`88daced6`，CI Run `51967060389` 全绿 `2701+49 passed, skipped=0`）上发起第一轮 `Builder != R1 != R2` 独立六维度审查（零 diff、零引导同一冻结提示词 SHA-256 `69d0a27816b35950705bf6f2396e64655fdb8ae6fd2645849b2d70976e04f0e1`）；本机代理出口 IP `58.152.106.57` 访问 `chatgpt.com` 返回 HTTP `403 blocked_vpn`（实测 `acct1/3/4/5/6/13` 均报 `no requirements token`），经用户授权改由两路严格冷启动本地电脑 Gemini Pro（Neon 任务模式）完成上下文隔离审查（注：双 Gemini 会话仅保证**上下文隔离**，不构成跨厂商模型多样性，且均非 `so-mcp` SQLite UUID）：
  - **R1**（`stamandbernardina@gmail.com`，会话 `93388bac2647a042`，回复 SHA-256 `c6b6357e1307e9f11b3b404a59b13b5baa271a6e83394048d0e83d36f84fc66e`）：`Final Verdict: APPROVE`（含 2 项 P2 + 1 项 P3）；
  - **R2**（`stamandbernardina@gmail.com`，会话 `1da36c6d2dfdcbdf`，回复 SHA-256 `1618af4179586c7375e0212c1b09d57e3c93e21b3c87e8ebef44aa8a7b297803`）：`Final Verdict: REJECT`（含 1 项 P1 + 3 项 P2）。
- **逐项源码复核与 v1.7 一次性闭环（`G-01`~`G-06` 全部 100% 属实并修正，同时 rebase 至 `e8984131`）**：
  1. **`G-01`（P1，R2 `F-01` + 协同评审）**：补入第 **10 处** `load_required_checks()` 调用点（`release_train_locking.py:521`，经 `release_train.py:482` 注入）、补全 **7 个** `main`/`origin/main` 硬编码模块（补 `release_train_locking.py:518`、`release_train_phase2.py:454-458`、`release_train_main_sync.py:852,938`），并明确 `inline_checks` 在 `release_train_selection.py:137` 支持 per-check `app_id` 前暂拒非 `15368` `app_id`；另注 `prune_orphaned_worktrees_and_tmp` CC 棘轮已顶死在 `48`。
  2. **`G-02`/`G-03`（P2，R1 `F-01`/`F-02` & R2 `F-02`）**：rebase 分支至 `e8984131` 消除 `BEHIND`；修正 `e8984131` 实测 `prod_total_sloc = 42676/42690`（余量 14 行）、`pr_preflight_receipt_reuse_helpers.py` 精确 **293 SLOC**（320 物理行）、以及 PR `#503 @ 162d7397` `repo_profile.py` 精确 **`911/1000`（SLOC `787`）**。
  3. **`G-04`（P2，R2 `F-03`）**：修正 `require_eleven_questions` 真实消费模块清单（移除 0 引用的 `release_train_evidence.py`，补齐真实 10 模块），并纳入 `release_train_eleven_questions.py:41` `DEFAULT_TARGET_REPO` 去硬编码。
  4. **`G-05`（P2，R2 `F-04`）**：在 `§5`/`§7` 补齐 `DELETE` 模式两项运行边界（父目录 `0755 root:root` 防 symlink TOCTOU 强校验 + `UMask=0077` 下 `SIGKILL` 残留 `0600 -journal` 热日志的瞬态 `OperationalError` 与下次 `root` 打开自愈边界）。
  5. **`G-06`（P3，R1 `F-03`）**：对齐双语 5 处环境变量/行号差集（`PROVENANCE_ALLOWED_REPOSITORY`、`AIMBA_RELEASE_TRAIN_ENTRYPOINT`、`_owner_approval_stage.py:211,230`、`sync_repo_baselines.py:50-51,116,364`），并在校验脚本中强制断言 `zh`/`en` 环境变量与 `file:line` 集合差集为零。

### 11.8 第二轮真跨厂商三方六维度独立冷启动审查与 v1.8 封口

- **席位、哈希与诚实取证边界披露**：在 PR `#500` v1.7（`3305374b`，CI Run `52055150559` 全绿）上发起第二轮真跨厂商 `Builder != R1 != R2` 冷启动六维度审查（零 diff、零引导）：
  - **R1 Gemini Pro Neon**（`2293780783@qq.com`，`host=local`，会话 `c54dce491ddf21c0`，提示词 SHA-256 `08cf0f8cf63aacb2fa939150a90e3f9d07e6d3a12da7ef07e85135f8f8cf2e54c9cb50062`，回复 SHA-256 `b219d759d5a44295762d9e970394c2caafa46230d4ca232a2860ced9e59ab87e`）：`Final Verdict: APPROVE`（0 BLOCKER/P0/P1/P2，2 处 P3 内部符号名笔误）；公开仓 `e8984131` 源码全量实测核验，`vm43-ops` 与 `chatgpt-session-ops` 诚实标为 `UNVERIFIED`。
  - **R2 ChatGPT `acct13`（`gpt-6`）**（会话 `6b30b7b4-ad84-83ee-85ee-bdf0f9d6cec4`，提示词 SHA-256 `8b13c786eb168c0f0c20f4d63bc15f056dc8174e9072bbc5a4f3a969b618fcb5`，回复 SHA-256 `22f81aa20fd0f1da72d618a11ea5d145379c451f3d6885077b13e25811bcb142`）：`Final Verdict: REJECT`（`F-00` BLOCKER、`F-01`/`F-03` P1、`F-02`/`F-04`/`F-05` P2；注：ChatGPT 沙箱无法直读 `raw.githubusercontent.com` Python 源码且按安全约束禁止触发人工确认弹窗 `get_file_contents`，叠加私有仓 `oahcom/vm43-ops` 无权限，故 `F-00` 为真实环境取证边界而非已证实源码漏洞）。
- **逐项复核与 v1.8 闭环**：
  1. **R1 `F-01`/`F-02`（P3，全部属实并修正）**：将全文 `_attestation_file_lock` 更正为 `_attestation_write_lock`（`_owner_approval_hmac.py:254`）；将 `§5` `list_all_profiles()` 更正为 `load_all_repo_profiles()`（`repo_profile.py:493`）；并统一中英 `oahcom/vm43-ops:opt/provenance-verifier/config.py:14,41-42` 前缀。
  2. **R2 `F-01`/`F-02`（P1/P2，全部属实并闭环）**：将分支 rebase 至已合入 `#503` 的最新 `main`（`f35b819d3cfabe722872ea9a50a90e3f9d07e6d3`），全量重测并刷新 `#503` 状态（`MERGED`）、静态预算（`81/81`、`44740/44740`，0 余量）、`repo_profile.py 545/1000` 及全部偏移 `file:line` 引用（如 `owner_gate_state.py:247-265,658`、`release_train_locking.py:206,212,252-253,395,403,416,498,501,521`、`release_train_main_sync.py:803,814,830,887,890`、`release_train_preflight.py:302`、`release_train_turbo.py:146`、`_release_train_turbo_lifecycle.py:41,555,574`、`pr_owner_gate.py:589`）。
  3. **R2 `F-03`（P1，属实并补强）**：在 `§3`/`§4.1`/`§6.1`/`§7`/`§8.1` 明确字节不等不足以证明只读权限，强制要求独立 GitHub App 最小权限发行主体 + 部署/启动期权限探针断言（拒绝含 `push`/`admin`/`contents:write`/`administration:write`/`actions:write` 凭据）+ 负向单测。
  4. **R2 `F-05`/`F-04`（P2，已显式建模）**：新增 `§10.1` 统一阶段状态矩阵（区分 `PROPOSED/IMPLEMENTED/VERIFIED/REVIEWED/ACCEPTED/MERGED` 与线上零变更），将 OIDC 实机抓包、多 UID SQLite、`SIGKILL`、systemd cgroup 与周期日志维持为 `NOT RUN` 硬验收项。
  5. **R2 `F-00`（BLOCKER，如实保留）**：ChatGPT Web 环境未能直接取证 Python 源码与私有 `vm43-ops`（保持 `UNVERIFIED`），后续实施 PR 须在具备完整源码/宿主机权限的独立审查席位上补齐核验。

### 11.9 v1.9 实施对齐与强制部署顺序（2026-12-28）

- **核心实现决策与接口收敛（已落在未合入 PR 栈中，不代表已上线）**：
  1. **环境变量统一**：控制面统一规范名 `AIMBA_REPO_PROFILES_DIR`（`#522` 保留弃用别名 `AIMBA_OWNER_GATE_PROFILES_DIR` 仅在 stderr 告警，冲突时 Fail-Closed 抛 `ValueError`，CLI `--profiles-dir` 优先级最高）。
  2. **Reusable Workflow 安全加固（`#528`）**：`signing_pubkey` 由明文 `inputs` 迁移至必填 `secrets`；`check_release_pr_owner_gate.py` 强制 HTTPS 主机/路径白名单 `so-mcp.oachom0831.xyz` + `/v1/owner-gate/trigger`、禁用重定向、有界 API 读取（10 MiB）与禁止 caller 覆盖 `enable_owner_gate`/`require_signature`/`trigger_url`/`oidc_audience`/`target_branch_pattern`/`trusted_logins`。
  3. **跨仓强制部署顺序（打破顺序将致生产故障）**：① 核验 `oahcom/aimba-release-train` `main` 保护规则已阻止 `force_push` 与分支删除（当前 Token `admin: false` 不可读细节，需仓库管理员确认）；② 按序合入控制面栈 `#500` → `#504` → `#506` → `#507` → `#510` → `#512` → `#522` → `#526` → `#528` → `#532` 并确认宿主机快照包含 `--ensure-locks-all` 与 `repo` 载荷；③ 合入绿灯卫星仓 PR（`cso#722`、`mc-dk#3`、`ocs#7`、`ama#189`）；④ 人工审阅并 `root` 部署 `vm43-ops`（`#208` → `#213` → `#215` → `#218`），**严禁在 `#522` 上线前部署 `#218`（`--ensure-locks-all`）或开启 `#208` `allowed_repositories`**。
  4. **诚实保留的已知安全与复杂度边界**：`cso#722` `.sha256` sidecar 仅防 CDN 漂移、不防拥有 `baseline-digest` 分支写权限者的篡改（后续需接入 `actions/attest-build-provenance` 消费端校验）；`reusable-baseline-digest.yml:253` 仍会吞掉瞬态 `ls-remote` 异常；`oidc.py` 尚有 `lstat → sqlite3.connect` 路径级 TOCTOU 残余；历史 ChatGPT R2 `REJECT` 尚未获得真跨厂商完整回复重闭环（`#500` v2.0 如实标注，不冒充已批准）。

### 11.10 v2.0 全栈同步 `main@2db16b38`、4 仓安全合入与 Gemini 复核闭环（2026-12-29）

- **全栈 Rebase 对齐与安全合入**：4 个零依赖绿灯 PR（`mc-decision-knowledge#3` `3a36f76e`、`opencode-supervisor#7` `1db1927b`、`ai-memory-adapter#189` `dadff0a3`、`vm43-ops#213` `06fb75ac`）已安全 squash 合并；控制面全栈 `#500` 及 `#504`–`#532` 已全部 rebase 至 `oahcom/aimba-release-train` 最新 `main@2db16b38e9e097829b236cd293beceb24bfa265a`（吸收 `07475d37`、`3fde5bb1` 与 `#511`，刷新 `complexity-budget.json` 至 `85 / 50404`）；`oahcom/vm43-ops#208`（`cfec6760`）、`#215`（`f1f525b9`）、`#218`（`15f89fdf`）已 rebase 至 `06fb75ac`；`oahcom/chatgpt-session-ops#722` 已 rebase 至 `769f6db857fdeef66a5582f7394f095d23c6481f`（`96c26009`，`19/19 SUCCESS`）。
- **本机 Pro Gemini 独立冷启动复核（`client=4`，`39f5ee1421d9b788`）**：给出 `CONDITIONAL_GO`（`0 BLOCKER / 0 P0 / 0 P1 / 2 P2`）；两项非阻断 P2（`P2-1` 本文件顶栏/状态表快照滞后、`P2-2` `vm43-ops#208/#215` 落后 `#213`）均已在本轮闭环（`0 BLOCKER / 0 P0 / 0 P1 / 0 P2`）。
- **已闭环缺陷与工程加固**：
  1. **`P0-1`（`vm43-ops#215` `7679051d`、`#218` `93acdd7f`）**：因 `systemd.exec(5)` 中 `EnvironmentFile=` 始终覆盖 `Environment=`（与行序无关，已在 WSL `systemd 255` 实测），删除伪行序断言，改在 `aimba-release-train-turbo@.service`、`aimba-release-train-single-pr.service` 与 `aimba-owner-gate-trigger.service` 中加入 `ExecStartPre=/usr/bin/python3 -I -c` 对最终合并后的 `os.environ` 实施强校验，并补齐冲突覆盖拒绝单测。
  2. **`selectors` + `errors` 融合与 `P2-1`（`#522` `e0520272`）**：将 `errors: str = "strict"` 干净融合至 `main` 的非阻塞 `selectors` 版 `scripts/ci/release_train_signal_guard.py`；为 `EvalSlotLease` 新增 `lease_lost: threading.Event`，在 `owner_gate_http_trigger.py` 与 `pr_owner_gate.py` 中将 `eff_stop` 接入 `stop_requested_fn` 实现租约失联时在途主动中止，并补齐单测。
  3. **零全局 `os.environ` 污染与 SIGTERM 门禁对齐（`#526` `57ba4c04`）**：移除 `ensure_locks_all` 对全局 `os.environ["AIMBA_REPO_PROFILES_DIR"]` 的写操作，改为通过 `inspect.signature` 显式透传 `profile`/`profiles_dir`（同步接线 `release_train.py:ensure_branch_locks` 且保持 `release_train.py < 600`）；`.github/workflows/ci.yml` 的 `SIGTERM_TEST_FILES` 扩展至 12 个文件（`min_tests = 116`）。
  4. **`P1-1`（`#528` `5f9c1f63`）**：保留 `cp_ref` 内联于 3 个 `reusable-*.yml`（必须在 `actions/checkout` 之前验签 OIDC JWT 并锁定 40 位控制面 SHA），在 `scripts/reusable/test_reusable_scripts_and_workflows.py` 中新增 6 个生产脚本总量 SLOC 棘轮（`<= 2152`）及 3 个 `cp_ref` 代码块字节级一致性断言，消除漂移与预算盲区。
  5. **`P2-2`（`#532` `af1fecc0`）**：将路径过滤型 `"test"`（`provenance-verifier-ci.yml`，纯 `.ai/**` PR 不触发）从 `oahcom__vm43-ops.json` `required_ci.checks` 移除，仅保留全量触发的 `"shell-tests"`（保持 `"enabled": false`），防止纯治理 PR 死锁。
  6. **既有 `main` 行为复核与说明**：`_release_train_turbo_lifecycle.py:225-232` 在 tick 1 前检查 `is_cycle_finished_fn(spec.cycle_gen)` 属上游 `main` 既定设计（防止空闲/早退周期触发无效后台 LLM 调用），不作改动；同时记录 `main` 上游 `test_release_train_turbo_hardening.py::test_10` 存在既有微秒级线程竞态 flake（非 `#496` 引入）。
- **外部阻塞项如实保留**：`BLOCKER-2`（`oahcom` 仓库管理员锁定 `aimba-release-train` `main` 保护/ruleset）、`BLOCKER-3`（`vm-43-ubuntu` 实机部署、忙态重启 cgroup 清零、真实多仓周期日志与 OIDC 抓包均为 `NOT RUN`）及 3 个红灯卫星仓（`9router#9`、`auto-swicth-ip#10`、`AiMemoryBrain#62`，控制面保持 `enabled: false`）。

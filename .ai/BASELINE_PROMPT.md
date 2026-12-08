# BASELINE_PROMPT — oahcom/aimba-release-train

- Repository: `oahcom/aimba-release-train`
- Default Branch: `main`
- Stack: Python 3 (`scripts/ci/*.py`, `scripts/ci/test_release_*.py`), YAML/JSON config (`scripts/ci/config/`), Governance & Owner Prompts (`14-ai-development/prompts/`, `docs/T8_release_train_owner_audit.*.md`), GitHub Actions (`.github/workflows/ci.yml`)
- Baseline Date: `2026-12-08`
- Authority Sources: `README.md`, `.github/workflows/ci.yml`, `scripts/ci/config/release-owners.json`, `14-ai-development/prompts/global/chatgpt-session-contract-v2.{en,zh-CN}.md`, `14-ai-development/prompts/global/gemini-l0-orchestrator-contract-v1.{en,zh-CN}.md`, `docs/T8_release_train_owner_audit.{en,zh-CN}.md`

## 1. 定位与边界

本仓库承载从 `oahcom/AiMemoryBrainArchitecture` 拆出的独立发布列车编排、集成证据审计及 Owner A–I 审批分发逻辑。

- 管控对象：`scripts/ci/*.py`、`scripts/ci/config/*`、`14-ai-development/prompts/**`、`docs/T8_release_train_owner_audit.*.md`、`.github/workflows/ci.yml`。
- 运行集成：外部仓 `oahcom/vm43-ops`（`main` 分支 `opt/aimba-release-train/run_from_main.sh`）直接从 `oahcom/aimba-release-train`（`main`）拉取 `scripts/ci` 与 `14-ai-development/prompts` 执行发布列车。
- 边界隔离：本仓库不承载 AMBA Rust crates 业务源码，也不承载 `vm43-ops` 宿主机 `sudoers` / `systemd` 运维脚本。

## 2. 前置工程门禁：先理解原代码设计意图、边界契约与不变量

在排查 bug、设计方案、修改代码/提示词或审查 PR 前，**必须先阅读并理解原代码的设计意图、边界契约、上下游调用链与防御性不变量**（含对应单测与契约文档）：

- 严禁仅针对报错表象打补丁、静默放宽或绕过 fail-closed 守卫，或以防御性冗余代码掩盖对原设计的不理解；任何有意演进边界契约的改动都必须在 Issue/PR 中给出明确论证。
- 改代码前与审查中均须完成 6 问工程门禁（解决问题、解决率、实战与测试、引入复杂度、复杂度治理与隐藏风险、每项新增逻辑是否直击根因）。

## 3. 分支与发布规则

- 在独立 worktree 新建特性/修复/文档分支开发，经独立审查与全量测试通过后通过 PR 合入 `main`。
- **历史不可变契约红线：** 已被取代的历史 `*-v1.md` 契约（如 `chatgpt-session-contract-v1.md`、`independent-reviewer-session-v1.md` 及历史 `owner-session-v1.md`）保持原样仅作审计归档，严禁修改；仅维护处于 `ACTIVE` 状态的现行契约与模板（如 `chatgpt-session-contract-v2.{en,zh-CN}.md`、现行 `Status: ACTIVE` 的 `gemini-l0-orchestrator-contract-v1.{en,zh-CN}.md` 及 `docs/T8_release_train_owner_audit.{en,zh-CN}.md`）。
- 面向 AMBA/AMD 发布列车编排逻辑时，须保持当日 `release/YYYY-MM-DD` 基线对齐、禁止预创建或使用次日 `release/YYYY-MM-DD+1`、禁止非当日 `release` 分支合入 `main`（历史遗留缺陷收尾除外），以及 `release/*` 与 Owner A–I 分支的特权创建约束。

## 4. 审查与验收红线

- 合并前必须全量跑通 CI 与本地测试：`python3 -m pytest -q scripts/ci/test_release_*.py`。
- **单文件行数硬基线：** 所有 `scripts/ci/*.py` 生产脚本（`test_*.py` 除外）须严格少于 `1,000` 行，严禁膨胀超限或通过压缩格式规避。
- **Fail-Closed 与 Prompt 格式不变量：** 严禁破坏 `AIMBA_RELEASE_APPROVAL`、`AIMBA_REVIEW_EVIDENCE`、trusted Git ref 读取、`session_id: NOT_AVAILABLE` 绑定及 `test_release_approval.py` 中的 prompt 格式断言。
- **双语同步：** `14-ai-development/prompts/global/` 与 `docs/` 下成对的中英文 `.en.md` / `.zh-CN.md` 规范文档必须保持语义同步。
- **独立三方六维审查：** 保持 `Builder != R1 != R2` 的冷启动会话隔离，连续两轮零问题 `APPROVE` 后方可推进合并。

## 5. 禁止事项

- 严禁入库任何凭据、token、cookie 或运行态临时文件。
- 严禁修改不可变历史 `*-v1.md` 归档契约或放宽 fail-closed 校验门禁。
- 严禁在未核验当前 `head_sha` / `release_sha` 与真实测试输出的情况下宣称通过。

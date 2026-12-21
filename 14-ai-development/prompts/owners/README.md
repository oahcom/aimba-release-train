---
document_metadata:
  steward: "Architecture Governance"
  domain: ai-development
  role: reference
  lifecycle:
    approval:
      decision_status: Draft
    evidence_verification:
      verification_status: Unverified
    usage_status: Active
    modification_status: Unchanged
  authority:
    canonical_status: Non-Canonical
    normative_status: Informative
    canonical_conflict_status: None
---

# Owner Prompt Directory / Owner 提示词目录

Each Owner has a separate ChatGPT conversation prompt. The prompt defines only that Owner's authority; all active prompts inherit the [global ChatGPT session contract v2](../global/chatgpt-session-contract-v2.en.md).

每个 Owner 都有独立的 ChatGPT 对话提示词。Owner 提示词只定义该 Owner 的权限范围；所有现行提示词均继承[全局 ChatGPT 会话契约 v2](../global/chatgpt-session-contract-v2.zh-CN.md)。

| Owner | Prompt |
|---|---|
| A — Principal Integration Architect | [owner-session-v2.md](A/owner-session-v2.md) — Global contract v2, 22:00 CST release train & Stage 2 Chief Release Owner |
| B — Domain Model Architect | [owner-session-v3.md](B/owner-session-v3.md) — Global contract v2 + domain identity is distinct from security identity |
| C — Agent Integration Architect | [owner-session-v2.md](C/owner-session-v2.md) — Global contract v2 & release-train approval alignment |
| D — Memory Brain Architect | [owner-session-v3.md](D/owner-session-v3.md) — Global contract v2 + bilateral D/I Forget contract agreement required |
| E — Memory Compiler Architect | [owner-session-v2.md](E/owner-session-v2.md) — Global contract v2 & release-train approval alignment |
| F — Memory Runtime Architect | [owner-session-v2.md](F/owner-session-v2.md) — Global contract v2 & release-train approval alignment |
| G — Memory Context Architect | [owner-session-v2.md](G/owner-session-v2.md) — Global contract v2 & release-train approval alignment |
| H — BMCP Protocol Architect | [owner-session-v2.md](H/owner-session-v2.md) — Global contract v2 & release-train approval alignment |
| I — Security & Governance Architect | [owner-session-v3.md](I/owner-session-v3.md) — Global contract v2 + security/Forget governance boundary clarified |
| J — CI, Testing & Release Quality Architect | [owner-session-v2.md](J/owner-session-v2.md) — Global contract v2 & Stage 1 `AIMBA_RELEASE_APPROVAL` (`PR -> release`) / `AIMBA_MAIN_PROMOTION_APPROVAL` (`release -> main`) for CI/test quality & release pipeline fail-closed checks |
| K — Anti-Over-Engineering & Simplicity Architect | [owner-session-v2.md](K/owner-session-v2.md) — Global contract v2 & Stage 1 `AIMBA_RELEASE_APPROVAL` (`PR -> release`) / `AIMBA_MAIN_PROMOTION_APPROVAL` (`release -> main`) for P1 structural complexity & simplicity |

The active table above lists the execution versions that take effect (`ACTIVE`) once reviewed (2/2 independent cold-start reviews) and promoted to `main` via the daily 22:00 CST release train (`release_train.py` loads `scripts/ci/config/release-owners.json` strictly from `main`'s trusted Git ref, preventing premature activation before promotion). Unmerged branch drafts remain `PROPOSED` until promoted to `main`. Executed versions must never be overwritten; create a new version (`v2`, `v3`, ...) for material changes.

上表列出经 2/2 独立冷启动审查通过并由每日 22:00 CST 发布列车合入 `main` 后正式生效的执行版本（`ACTIVE`；`release_train.py` 仅从 `main` 的可信 Git 引用读取 `scripts/ci/config/release-owners.json`，合入前不会提前激活）。未合入 `main` 的分支草稿均为 `PROPOSED`。已经执行的版本不得覆盖；重大变更必须创建新版本（`v2`、`v3` 等）。


## Historical prompt versions / 历史提示词版本

- **Owner A v1 — SUPERSEDED / HISTORICAL.** Retained unchanged for audit only; not a current execution entry point. All new Owner A work MUST use [owner-session-v2.md](A/owner-session-v2.md).
- **Owner B v1 & v2 — SUPERSEDED / HISTORICAL.** Retained unchanged for audit and historical replay only. Neither is a current execution entry point. All new Owner B work MUST use [owner-session-v3.md](B/owner-session-v3.md).
- **Owner C v1 — SUPERSEDED / HISTORICAL.** Retained unchanged for audit only; not a current execution entry point. All new Owner C work MUST use [owner-session-v2.md](C/owner-session-v2.md).
- **Owner D v1 & v2 — SUPERSEDED / HISTORICAL.** Retained unchanged for audit only; not a current execution entry point. All new Owner D work MUST use [owner-session-v3.md](D/owner-session-v3.md).
- **Owner E v1 — SUPERSEDED / HISTORICAL.** Retained unchanged for audit only; not a current execution entry point. All new Owner E work MUST use [owner-session-v2.md](E/owner-session-v2.md).
- **Owner F v1 — SUPERSEDED / HISTORICAL.** Retained unchanged for audit only; not a current execution entry point. All new Owner F work MUST use [owner-session-v2.md](F/owner-session-v2.md).
- **Owner G v1 — SUPERSEDED / HISTORICAL.** Retained unchanged for audit only; not a current execution entry point. All new Owner G work MUST use [owner-session-v2.md](G/owner-session-v2.md).
- **Owner H v1 — SUPERSEDED / HISTORICAL.** Retained unchanged for audit only; not a current execution entry point. All new Owner H work MUST use [owner-session-v2.md](H/owner-session-v2.md).
- **Owner I v1 & v2 — SUPERSEDED / HISTORICAL.** Retained unchanged for audit only; not a current execution entry point. All new Owner I work MUST use [owner-session-v3.md](I/owner-session-v3.md).
- **Owner J v1 — SUPERSEDED / HISTORICAL.** Retained unchanged for audit only; not a current execution entry point. All new Owner J work MUST use [owner-session-v2.md](J/owner-session-v2.md).
- **Owner K v1 — SUPERSEDED / HISTORICAL.** Retained unchanged for audit only; not a current execution entry point. All new Owner K work MUST use [owner-session-v2.md](K/owner-session-v2.md).
- **Owner A v1 — 已被取代 / 历史版本。** 原文件保持不变，仅用于审计，不得作为当前执行入口。所有新的 Owner A 工作必须使用 [owner-session-v2.md](A/owner-session-v2.md)。
- **Owner B v1 与 v2 — 已被取代 / 历史版本。** 原文件保持不变，仅用于审计和历史回放，不得作为当前执行入口。所有新的 Owner B 工作必须使用 [owner-session-v3.md](B/owner-session-v3.md)。
- **Owner C v1 — 已被取代 / 历史版本。** 原文件保持不变，仅用于审计，不得作为当前执行入口。所有新的 Owner C 工作必须使用 [owner-session-v2.md](C/owner-session-v2.md)。
- **Owner D v1 与 v2 — 已被取代 / 历史版本。** 原文件保持不变，仅用于审计，不得作为当前执行入口。所有新的 Owner D 工作必须使用 [owner-session-v3.md](D/owner-session-v3.md)。
- **Owner E v1 — 已被取代 / 历史版本。** 原文件保持不变，仅用于审计，不得作为当前执行入口。所有新的 Owner E 工作必须使用 [owner-session-v2.md](E/owner-session-v2.md)。
- **Owner F v1 — 已被取代 / 历史版本。** 原文件保持不变，仅用于审计，不得作为当前执行入口。所有新的 Owner F 工作必须使用 [owner-session-v2.md](F/owner-session-v2.md)。
- **Owner G v1 — 已被取代 / 历史版本。** 原文件保持不变，仅用于审计，不得作为当前执行入口。所有新的 Owner G 工作必须使用 [owner-session-v2.md](G/owner-session-v2.md)。
- **Owner H v1 — 已被取代 / 历史版本。** 原文件保持不变，仅用于审计，不得作为当前执行入口。所有新的 Owner H 工作必须使用 [owner-session-v2.md](H/owner-session-v2.md)。
- **Owner I v1 与 v2 — 已被取代 / 历史版本。** 原文件保持不变，仅用于审计，不得作为当前执行入口。所有新的 Owner I 工作必须使用 [owner-session-v3.md](I/owner-session-v3.md)。
- **Owner J v1 — 已被取代 / 历史版本。** 原文件保持不变，仅用于审计，不得作为当前执行入口。所有新的 Owner J 工作必须使用 [owner-session-v2.md](J/owner-session-v2.md)。
- **Owner K v1 — 已被取代 / 历史版本。** 原文件保持不变，仅用于审计，不得作为当前执行入口。所有新的 Owner K 工作必须使用 [owner-session-v2.md](K/owner-session-v2.md)。
- **Global ChatGPT Session Contract v1 — SUPERSEDED / HISTORICAL.** Retained unchanged for audit only; all active multi-agent and release-train sessions MUST use [chatgpt-session-contract-v2.en.md](../global/chatgpt-session-contract-v2.en.md).
- **全局 ChatGPT 会话契约 v1 — 已被取代 / 历史版本。** 原文件保持不变仅作审计归档；所有现行多 Agent 与发布列车会话必须使用 [chatgpt-session-contract-v2.zh-CN.md](../global/chatgpt-session-contract-v2.zh-CN.md)。

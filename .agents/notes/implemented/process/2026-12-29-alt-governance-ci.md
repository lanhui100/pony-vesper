# Agent Note: adapt existing CI pipeline into ponygo governance

Status: implemented

## Problem

仓库已有一条 `.github/workflows/ci.yml`（Rust workspace 的测试、clippy、MCP 冒烟与 GPUI 检查），ponygo 将其识别为既有治理形态（ci 类），在未登记适配决策前 `ponygo status` 会持续告警。若另建独立治理 workflow，同仓会出现两套互不知道的 CI 入口。

## Decision

既有 `.github/workflows/ci.yml` 保持为唯一远端流水线，在其末尾增加 `governance` job 调用 `bash .meta/gates/ci-verify.sh`（门禁逻辑本体在仓内，CI 只是薄壳）；`ponygo init` 生成的独立 `.github/workflows/ponygo-governance.yml` 移除，避免同一门禁跑两遍。既有 CI 的测试/检查 job 原样保留。

## Alternatives considered

- 保留两份 workflow（ci.yml + ponygo-governance.yml）：双入口会各跑一遍同样门禁，且未来改门禁容易只改其一。
- 把门禁逻辑内联进 ci.yml 的 shell 步骤：判定逻辑离开仓内脚本后就无法本地复现，违背「门禁本体在仓内、CI 只调一步」。

## Consequences

- 治理门在既有 CI 里随所有 push/PR 运行，本地等价命令是 `bash .meta/gates/ci-verify.sh`。
- 未来新增流水线步骤走 `ci.yml`，不再新建 governance workflow。

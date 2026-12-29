# Agent Note: adopt ponygo governance

Status: implemented

## Problem

pony-vesper 是新建立的空仓库，除 README 与 .gitignore 外没有任何工程质量管理载体：决策没有去处，机械可查的承诺没有门禁，提交与 CI 上也没有校验。仓库开始积累代码后，"为什么这样做"与"这条规则是否还算数"只能靠记忆回答。

## Decision

在仓库根植入 ponygo 治理框架并定级 L1：`.meta/` 承载宪法、门禁与治理状态（`.meta/meta.yaml` 的 `level` 是当前档位），`.agents/notes/` 承载决策记录，`.agents/skills/` 承载基线技能。本地层挂 `.githooks/pre-commit` 跑暂存区 ADR 格式门，远端层由 `.github/workflows/ponygo-governance.yml` 调 `.meta/gates/ci-verify.sh` 做全树校验；常载命约由 `.meta/constitution/constitution.md` 经 `ponygo sync` 投影到根 `AGENTS.md` 与 `CLAUDE.md`。

验证入口：`ponygo status` 无 FAIL/WARN，`bash .agents/skills/write-adr/verify-note.sh` exit 0。

## Alternatives considered

- 自建轻量治理（CONTRIBUTING.md + CODEOWNERS + CI 脚本）：可控，但决策记录的路径规范、状态轴与格式判据都要自己重写并自己维护，重复实现只会多一处漂移源。
- 暂不建治理，等有代码再说：省下此时成本，但空仓库是成本最低的时点，骨架由模板生成；越晚补越容易与既有目录结构打架。
- 引入更重的流程框架（审批流与多人角色）：仓库目前没有代码与协作者分工，配置成本换不到对应收益，超出 L1 所需。

## Consequences

- 非平凡变更须先落一条带 `## Alternatives considered` 的决策记录，与代码同提交或先于代码；漏写属判断问题靠 review，写坏的记录由门禁拦截。
- 本地提交在秒级 pre-commit 被 ADR 格式门拦截，远端 CI 跑全树校验，两者判据同源（`verify-note.sh`）。
- 升 L2（门禁矩阵与文档分层）需先满足 L1 退出标准，不在本次范围。

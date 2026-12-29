# Agent Note: harden the three gate layers

Status: implemented

## Problem

CI 在 `5dd777e` 与 `e57afd3` 上连续失败：`cargo clippy -- -D warnings` 被新 stable（1.101）的 `chunks_exact`/`collapsible_match` lint 拦下，而本地 MSRV 1.91.1 看不到这些 lint。同时三层门禁存在形状缺口：中继层（pre-push）不存在；远端层缺 `cargo fmt --check`、缺 MSRV 校验、缺 `--locked` 与缓存/并发/最小权限；`.meta/gates/README.md` 宣称的实例卫生门 `scratch-hygiene.sh` 从未落盘，且 `.scratch/` 被 Git 跟踪、`.gitignore` 未声明它。

## Decision

- 代码侧修掉三处 Clippy：`crypto.rs` 用 `slice::as_chunks::<64>()`/`as_chunks::<4>()` 替代常量大小 `chunks_exact`；`gate.rs` 把密码框按键判断折叠进 match guard。全仓 `cargo fmt --all`。
- 中继层新增 `.githooks/pre-push`：`cargo fmt --all -- --check` + `.meta/gates/ci-verify.sh`；无工具链时打印跳过而不阻断，缺门禁脚本时 fail-closed。
- 实例门 `.meta/gates/scratch-hygiene.sh` 落盘并配同名负样本 `scratch-hygiene.spec.sh`：拦（a）`.scratch/` 被跟踪（b）根 `.gitignore` 缺声明（c）CI/发布链引用 `.scratch`；`.scratch/README.md` 从索引移除且 `.gitignore` 声明 `.scratch/`。
- 远端 CI 加固：`cargo fmt --check`（ubuntu）、`--locked` 全链路、`Swatinem/rust-cache`、`timeout-minutes`、PR `concurrency` 取消、顶层 `permissions: contents: read`；新增 `msrv` job 用 `dtolnay/rust-toolchain@1.91.1` 验证声明 MSRV；新增 `lint-workflows-and-scripts` job：`scripts/check-version-sync.mjs` + `actionlint`（固定 1.7.7、校验 checksum）+ `shellcheck`（hooks/gates/scripts）；`governance` job 增加 scratch-hygiene 门与 spec。

## Alternatives considered

- 把 CI toolchain 钉到 1.91.1 而不再跑 stable：绿得稳，但永远看不到新 lint；折中是 MSRV 与 stable 双跑（stable 抓新 lint，MSRV 证明声明不虚）。
- 让 pre-push 跑完整测试：抓得更多但与远端层重复，推一次要等分钟级；10 秒层只做格式 + 全树治理门。
- 用 husky/lefthook 管理钩子：引外部运行时，且 `core.hooksPath=.githooks` 已被现有框架采用。
- 在 CI 里用 `curl | bash` 装 actionlint：省缓存代码但不可复现；改为固定版本 + checksum 校验后安装。

## Consequences

- 推送前多约 3 秒；本地 `cargo clippy` 不再先绿后红。
- `.scratch/` 不再入库；卫生门由 CI 单点接线。
- 新增依赖更新时 `--locked` 会直接在 CI 报错，必须同提交改 `Cargo.lock`。

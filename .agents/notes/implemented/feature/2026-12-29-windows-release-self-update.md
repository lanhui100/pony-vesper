# Agent Note: Windows release pipeline and self-update check

Status: implemented

## Problem

仓库没有发版通道：无 tag 触发、无产物分发、客户端无法知道有新版本。`pony-speak` 已验证「MinIO 主镜像 + GitHub 兜底 + latest.json manifest」的模型；本项目需要等价物，但产物是单个 `pony-vesper.exe`（含 GPUI HUD），不是 Tauri 安装包，也没有签名密钥。

## Decision

- 发版：`.github/workflows/release.yml`，`v*.*.*` tag 触发（可 dispatch 重放）。preflight 校验 tag 形状/在 main 上/版本三处一致（`scripts/check-version-sync.mjs --tag`）/MinIO secrets 存在/无已发布 release/版本严格递增。`windows-latest` 用 `--features gpui-native,os-native,self-update` 构建，冒烟 `--version`，打包 `pony-vesper_<ver>_x64.zip` + `.sha256` + `latest.json`，上传 draft。`publish` job 校验摘要、镜像 zip/清单到 MinIO `s3://pony-vesper/`（主，重试 5 次 + 回读校验），公开 draft 为 latest，再做 GitHub fallback 与镜像回读双重核验。
- 客户端：`pony-vesper-core::update` 纯 std 逻辑——解析 `latest.json`（version/pub_date/platforms.windows-x86_64.{url,sha256,size}）、严格 X.Y.Z 比较（预发布 fail-closed）、端点顺序 `[MinIO, GitHub]` 镜像优先失败回退、拒绝非 https 与超 64 KiB 清单、产物 SHA-256 校验。CLI 新增 `--check-update`，网络传输在可选 feature `self-update`（`ureq` + rustls）里，输出单行 JSON；默认构建仍 100% pure std 零外部 crate。CI 在 ubuntu 上单独对该 feature 跑 `cargo clippy -p pony-vesper-cli --features self-update --all-targets -D warnings`，防止可选代码在两次发版之间腐化。
- `CURRENT_PLATFORM` 未发布平台（非 windows-x64）映射到不存在的键，fail-closed。

## Alternatives considered

- 用 Tauri updater / minisign 签名：本仓不是 Tauri 应用且无签名密钥；先落「覆盖 HTTPS + 内容摘要」的最小面，签名密钥见 limitations 不假装已具备。
- 把 HTTP 客户端塞进默认构建：破坏「默认纯 std 离线可编译」硬约束；放到可选 feature。
- 只发 GitHub Release 不建 MinIO 镜像：实现最省，但从无「主镜像先可用、兜底后补」的语义；用户明确要求 MinIO 优先。
- 客户端直接比 GitHub latest tag：需要另一次 API 调用且无内容摘要；manifest 是单一契约。

## Consequences

- 发版前必须配好 `MINIO_S3_ACCESS_KEY`/`MINIO_S3_SECRET_KEY`；缺任一 preflight 即拒绝。
- `latest.json` 的真实性依赖 HTTPS 主机与 GitHub/MinIO 两端校验，**没有**密码学签名（限制写入 core/cli README）；引入签名需先定密钥托管。
- 目前只有 `windows-x86_64` 一个平台键；其它平台 `--check-update` 返回 `unsupported` 平台缺资产错误。

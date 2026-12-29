# Pony-Vesper (GPUI Edition) 整体架构与分阶段实施方案 (v2 — 双路对抗审核整改版)

## 1. 项目目标与设计约束
构建一个纯 Rust + GPUI (`=0.3.0`) 的跨平台桌面操作代理（Pony 品牌语音优先桌面代理），严格遵循以下硬约束：
1. **零外部依赖离线可编译核心**：当前沙箱为无头 Linux x86_64、`rustc 1.91.1` 且无离线 crates.io 缓存。因此所有默认构建目标（`cargo test --workspace`）采用 **100% pure `std` Rust**（内置最小化 JSON 解析/序列化、SHA-256/HMAC、Luhn 卡号校验、线性时间脱敏扫描器、状态机与协议引擎），不依赖任何 crates.io 包即可离线通过编译与测试；真实桌面图形与 OS 原生绑定（`gpui = "=0.3.0"`、`gpui_platform = "=0.3.0"`、OS FFI、`cpal`/`ort`）严格隔离在可选 feature（`gpui-native`、`os-native`）之后，绝不进入沙箱默认构建。
2. **执行器无关（Executor-Agnostic）核心**：核心层采用 `std::sync` 通道 + 步进状态机（`step(event)`），不硬绑定 `tokio`，避免与 GPUI 底层 `smol` 执行器冲突。
3. **编译期安全门禁（Capability Pattern）**：`pony-vesper-platform` 的所有写入/执行接口（点击、输入、滚动、启动应用、执行命令）**仅接受** `pony-vesper-safety` 私有构造签发的 `ApprovedAction<T>`，让绕过 `SafetyGate` 在**编译期报错**。
4. **严格无环 DAG 依赖拓扑**：
   ```text
   pony-vesper-safety (最底层，零内部依赖，唯一安全/策略/凭据脱敏真源)
        ↑
   pony-vesper-platform (仅依赖 pony-vesper-safety；定义 PlatformDriver / OverlayWindowExt / TrayAdapter + MockPlatformDriver)
        ↑
   pony-vesper-core (依赖 safety + platform；AgentLoop 表驱动状态机、快路径、BYOK LLM、ZDR 硬约束、Reserve-Reconcile CostGuard、Skills/Undo)
        ↑
   ┌────┴──────────────┬────────────────────┐
   pony-vesper-voice        pony-vesper-mcp                pony-vesper-ui
   (仅依赖 safety)     (依赖 safety+platform+core  (依赖 safety+platform+core+voice；
                        无头 stdio 服务，          消费 HudSnapshot + Command DTO；
                        绝不依赖 ui)               纯 Rust ViewModel + feature-gated gpui-native)
        └──────────────┴────────────────────┘
                       ↑
                  vesper (根 CLI 二进制，负责按模式组装桌面端或无头 --mcp 入口)
   ```

## 2. 核心安全与系统架构整改要点（针对 Gate 0 全部 P0/P1 闭环）

### 2.1 SafetyGate 与编译期 Capability 强制 (`pony-vesper-safety`)
- **上下文联合风险定级 (`Action × TargetContext × TriggerSource`)**：
  - 禁止仅按动作类型放行 `click`/`type`：在终端（Terminal/Shell）、敏感浏览器域（网银/支付/OAuth/邮件发送）、系统设置或提交/发送/付款按钮上的 `click`/`type`/`Enter` 自动升格为 `HighRisk`。
  - 明确标记 `Reversibility::Reversible(inverse_action)` 与 `Reversibility::Irreversible`；不可逆动作严禁依赖 Undo 栈兜底。
  - `HardBlocked`：密码输入框（`is_password_field = true`）自动输入、受保护系统路径破坏性命令、尝试伪造确认令牌，一律硬拦截。
- **密码学绑定与防 TOCTOU 的 `ConfirmationToken`**：
  - Token 绑定：`SHA-256(session_id | action_type | canonical_args | target_pid | window_id | ui_state_hash | expires_at)`。
  - 原子一次性消费（`consume_once`），默认 TTL ≤ 30s，超时自动失效拒绝。
  - 执行前瞬时校验当前目标 PID、窗口句柄与 `ui_state_hash` 是否仍与签发时一致，不一致直接按 TOCTOU 拒绝。
- **MCP 无交互通道 Fail-Closed**：
  - 严禁 MCP 客户端传入 `confirm=true` 或自签 `ConfirmationToken`。
  - `HighRisk` 必须通过本地受信 Out-of-Band 确认通道（`HumanApprovalChannel`，由 `pony-vesper-ui` 提供）；在无头/无 UI 或超时未响应时，**必须 fail-closed 直接拒绝**并返回结构化错误 `CONFIRMATION_REQUIRED_UNAVAILABLE`。
- **Privacy Shield（进程级 + 像素级 + 日志/环境全链路）**：
  - 排除规则基于 **可执行文件路径 / Bundle ID / PID / 窗口类名**（不止窗口标题）。
  - `Screenshot` 采集结合敏感区域边界框（`sensitive_regions`）执行**像素级不可逆涂黑（masking）**；隐私过滤异常时 fail-closed 拒发截图。
  - 文本/日志/Undo 栈统一使用 `Redacted<String>` 包装敏感字段；线性时间扫描器脱敏 API Key / Bearer / PEM 私钥，信用卡号经 **Luhn 算法校验** 降误伤且无 ReDoS 风险。
  - 子进程拉起强制 `env_clear()` + 最小白名单（`PATH`, `HOME`, `LANG`, `TERM`），绝不继承自身 API Key；严禁 Shell 字符串拼接，统一参数数组 `argv`。

### 2.2 并发打断、防卡键与浮窗能力下沉 (`pony-vesper-platform` & `pony-vesper-core`)
- **防自我打断 + 防卡键（RAII `InputGuard`）**：
  - 每次合成输入打上 `synthetic_event_tag`，硬件钩子忽略带此标记的事件，防止“Agent 移动鼠标 → 触发自身暂停”死循环。
  - 引入单调递增 `generation_id` 取消令牌；任何 `Interrupted` 触发 `generation_id += 1`，且 `InputGuard` 在 Drop 时强制调用 `release_all_modifiers_and_buttons()`，杜绝 `mouse_down`/`key_down` 卡死。
- **表驱动 AgentLoop 状态机**：
  - 显式穷举 `(AgentState, AgentEvent)` 转移表，包含 `Planning` 超时、`Confirming` 超时（≤30s）、`Executing` 断连与 `GlobalKillSwitch`（双按 Esc 立即清空队列并作废全部未消费 Token）。
- **浮窗 OS 能力下沉与 Wayland 降级**：
  - 在 `pony-vesper-platform` 定义 `OverlayWindowExt`（`set_non_activating`、`set_click_through`、`set_exclude_from_capture`）与 `TrayAdapter`（自建薄封装替代与 `gpui 0.3.0` 版本冲突的 `gpui-tray`）。
  - Linux/Wayland 合成器不支持 `exclude_from_capture` 时，自动走 `capture_hide_fallback`（隐藏 Overlay → 截屏 → 恢复）。

### 2.3 ZDR 硬约束、Reserve-Reconcile CostGuard 与安全语音/MCP 边界
- **DeepSeek 零数据留存（ZDR）代码级硬约束**：开启 ZDR 时在请求构造层强制锁定 `data_collection = "deny"` 与 `allow_fallbacks = false` 并校验端点白名单，不满足直接 fail-closed 拒发。
- **CostGuard（原子 Reserve → Reconcile + 持久化）**：请求发包前按保守上限预扣，响应完成后按真实 `usage` 退差额（未知 usage 按 `max_tokens` 保守计账）；支持持久化快照与 UTC 00:00 每日重置，防止并发流式请求击穿或重启清零。
- **`pony-vesper-voice` Partial Transcript 安全边界**：`partial transcript` 仅允许触发**只读/幂等/零 AI 额度**的本地意图预览与预热，**禁止**直接触发写副作用或云端付费 LLM；语音识别结果也**禁止**直接批准 `HighRisk` 的 `ConfirmationToken`（防环境音/扬声器攻击）。
- **`pony-vesper-mcp` `stdout` 零污染与输入校验**：全局日志强制走 `stderr`；限制单帧最大字节数（默认 1 MiB）、校验坐标非 NaN/越界、拒绝未知字段；`stdout` 严格仅输出合法 JSON-RPC 2.0 单行帧。

## 3. 分阶段实施与对抗测试门禁

| 阶段 | 核心交付内容 | 强制正面 + 负面/对抗测试门禁 |
| :--- | :--- | :--- |
| **Phase 0** | 本方案 `ARCHITECTURE_PLAN.md` (v2) | 两路对抗审核均给出 `APPROVE` |
| **Phase 1** | Workspace 骨架 + `pony-vesper-safety` + `pony-vesper-platform` (Trait/Mock/InputGuard/OverlayExt) | 离线 `cargo test` 全绿；覆盖：编译期 Capability 约束、组合低风险升格、Token 重放/篡改/TOCTOU/超时、密码框硬阻断、像素级涂黑与 fail-closed、Luhn 卡号校验、`env_clear` 白名单、防自我打断与 RAII 卡键释放 |
| **Phase 2** | `pony-vesper-core` (表驱动 AgentLoop、快路径路由、BYOK Provider + ZDR 硬约束、Reserve-Reconcile CostGuard、Undo/Skills) | 离线 `cargo test` 全绿；覆盖：状态机非法转移与超时回退、ZDR 参数锁定与非白名单拒发、CostGuard 并发预留不击穿与重启持久化、Prompt Injection 不可信上下文隔离、不可逆动作拒绝 Undo 兜底 |
| **Phase 3** | `pony-vesper-voice` (VAD/流式状态机/Partial 只读边界/唤醒休眠) + `pony-vesper-mcp` (纯 std JSON-RPC 2.0 `stdio` Server) | 离线 `cargo test` 全绿；覆盖：Partial 禁触发副作用、语音禁批 HighRisk Token、MCP 伪造 `confirm=true` 被拒、无 UI 时 HighRisk fail-closed、畸形/超长 JSON-RPC 帧拒绝、`stdout` 纯净度校验 |
| **Phase 4** | `pony-vesper-ui` (纯 Rust HUD/Overlay/Settings ViewModel + `#[cfg(feature = "gpui-native")]` GPUI `=0.3.0` 层) + 根 `pony-vesper` CLI 入口 | 全仓 `cargo test --workspace` & `cargo clippy --workspace -- -D warnings` 零告警；端到端模拟完整语音→规划→OOB 确认→执行→打断/撤销链路；附桌面真机（`rustc >= 1.95`）验收清单 |

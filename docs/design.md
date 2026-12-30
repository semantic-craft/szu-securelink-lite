# 技术架构与实证记录

## 1. 背景与基线事实

官方客户端（`com.wangsu.securelink` 3.11.1.1272）基于 Electron + Go `SecureLink_Client` + C++ `SecureLink_Core` + `SecureLink_Agent` + `SecureLink_DP` 构建，应用体积约 438 MiB，常驻 12 个进程，空闲 RSS 约 682 MiB。

本项目通过静态契约恢复与黑盒实证，在不复制任何厂商代码或密钥的前提下，构建了完全独立的原生客户端 **荔连（SZU SecureLink）**，空闲状态仅需单进程常驻，核心数据面峰值 RSS 约 2.09 MiB。

## 2. 三层架构设计

| 层级 | 目录与核心模块 | 职责与安全边界 |
| --- | --- | --- |
| **桌面交互与数据面核心（Rust + 原生 AppKit）** | [`src/desktop/window.rs`](../src/desktop/window.rs)、[`src/desktop/host_api.rs`](../src/desktop/host_api.rs)、[`src/desktop/preferences.rs`](../src/desktop/preferences.rs)、[`crates/host-macos`](../crates/host-macos/src/lib.rs)、[`platforms/macos/src/SecureLinkNativeApp.mm`](../platforms/macos/src/SecureLinkNativeApp.mm)、[`WorkbenchViewController.mm`](../platforms/macos/src/WorkbenchViewController.mm)、[`DiagnosticsViewController.mm`](../platforms/macos/src/DiagnosticsViewController.mm)、[`SettingsViewController.mm`](../platforms/macos/src/SettingsViewController.mm)、[`src/desktop/tray_bridge.rs`](../src/desktop/tray_bridge.rs)、[`src/tunnel_actor.rs`](../src/tunnel_actor.rs)、[`src/agent_control.rs`](../src/agent_control.rs)、[`src/shortcuts.rs`](../src/shortcuts.rs)、[`src/network/dns.rs`](../src/network/dns.rs)、[`src/network/ctrl.rs`](../src/network/ctrl.rs) | 采用纯 Safe Rust 核心加版本化 JSON 宿主契约（`HOST_ABI_VERSION = 1`），驱动模块化 macOS 原生 AppKit 窗口（`NSWindow`、`NSSwitch`、`NSPopUpButton`、支持中文输入法防打断的 `NSSearchField`、`NSAlert` 自定义入口表单、可视化「网络诊断」页与 `SettingsInfoTipButton` `?` 气泡）、三态菜单栏模板图标与持久化 4 槽快捷直达（`workbench-state.json`）、`ShellPresence` Dock/菜单栏双端显隐状态机、显式 `ActorTunnelState` 监控状态机（含 15 秒探活与唤醒重校）、本机 AI 代理 CLI 控制面与单实例 Unix domain socket（`0600`）合并协调；所有校内跳转 URL 强制校验 `http/https` scheme。 |
| **零信任控制面（Pure Foundation Swift）** | [`Sources/SecureLinkApp/Main.swift`](../Sources/SecureLinkApp/Main.swift)、[`SessionModel.swift`](../Sources/SecureLinkApp/SessionModel.swift)、[`EngineLocator.swift`](../Sources/SecureLinkApp/EngineLocator.swift)、[`Sources/SecureLinkTransport/`](../Sources/SecureLinkTransport/OpenVPN/BackendNetworkConfiguration.swift)、[`Sources/SecureLinkCore/`](../Sources/SecureLinkCore/Authentication/CASConnectionFlow.swift) | 零 SwiftUI/AppKit 依赖，独立实现 Sheeta API 加密封装、深大 CAS 统一身份认证回跳校验（`securelink://`）、设备环境同步与 `--headless-tunnel-worker` 无头隧道工作进程。认证通过后立即拉起数据面，不阻塞于应用列表请求，失败时先发出结构化 `FAILURE:` 再退出。 |
| **特权隧道与路由执行器（C++17 / ObjC++）** | [`native/openvpn3-handshake/data_engine.mm`](../native/openvpn3-handshake/data_engine.mm)、[`native/network-helper/executor_main.mm`](../native/network-helper/executor_main.mm)、[`native/network-helper/plan_ops.hpp`](../native/network-helper/plan_ops.hpp)、[`native/network-helper/ipc.mm`](../native/network-helper/ipc.mm) | 基于定制 OpenVPN 3 TCP 混淆传输层与系统 LaunchDaemon（`local.szu.securelink.helper-executor`）。通过 `LOCAL_PEERCRED`、内核 `audit_token` 与 `SecCodeCopySigningInformation` 校验证书/CDHash，创建 `utun` 接口、去重注入校内静态路由（[`vendor-static-routes.json`](../native/network-helper/vendor-static-routes.json)，跳过已由 `plan.dns_host_routes` 拥有的主机路由）与隧道内 DNS 动态 `/32` 主机路由，launchd 模式下空闲 15 秒自动退出，并在会话结束时按事务日志精确回滚。 |

## 3. 关键工程决策

1. **与另一款联网软件共存分流**：校内部分业务与数据库跳转链在本机同时运行另一款联网软件时容易发生虚拟地址段或 DNS 抢答冲突。客户端通过校内网段静态路由加隧道内 DNS 预解析动态下发 `/32` 主机路由，仅接管校内流量并在断开时按事务日志完整回滚，实现无需关闭另一款联网软件即可直通校内资源。
2. **133 条路由装填期防误杀**：macOS 特权执行器顺序执行 133 次 `/sbin/route -n add` 耗时约 11.4 秒。[`src/tunnel_actor.rs`](../src/tunnel_actor.rs) 的纯函数 `step_watchdog_tick` 仅负向超时或正向探测到 `utun` 时迁移状态，严禁在路由装填窗口内误杀 `executor-engine`。
3. **特权安装与文件安全硬化**：特权守护进程及信任锚点采用临时文件校验后 `rename` 原子替换并设置 `uchg` 不可变标志；IPC 套接字与事务日志严格限制为 `0600` 权限，构建脚本拒绝符号链接跟随（`O_NOFOLLOW`）。

## 4. CLI、网络诊断与 MCP

- 隧道识别覆盖旧地址池和 `10.6.0.0/15`。Rust 活性探测使用 `ifconfig` 给出的有效对端，缺失时使用校内 DNS `192.168.247.6`。Swift 数据会话以同一个 DNS 地址为 ICMP 探针，`verified` 回执门控无头工作进程的 560 秒会话续期。
- [`campus_diag`](../src/campus_diag.rs) 通过系统解析器获取 `ehall.szu.edu.cn`、`authserver.szu.edu.cn`、`www1.szu.edu.cn`、`cwpt.szu.edu.cn` 的地址，逐一检查 IPv4 的 Fake-IP 与 `route -n get` 出口，并核对 `scutil --dns` 的补充解析器和 `scutil --proxy` 的系统代理及域名排除。环境代理仅报告变量名。若系统存在公网 IPv6 默认路由，且 `ehall.szu.edu.cn` 有 AAAA 结果，报告潜在 IPv6 绕行。
- `diagnose --json` 和 `health-check --network` 共用上述诊断。诊断中的 Surge 建议可合并到现有 `[General]` 和 `[Rule]` 配置，`...` 表示现有条目。网络检查全绿时，输出 AGY 独立浏览器分区的首次设备信任验证说明。 [Surge General 配置](https://manual.nssurge.com/profile/general.html)
- [`mcp_server`](../src/mcp_server.rs) 通过 `szu-securelink mcp` 提供本地 JSON-RPC 2.0 服务，支持按行 stdio 及 `Content-Length` 帧，并按请求格式回包。五个工具复用本地 CLI 控制面或只读诊断。建连工具的 `timeout_secs` 默认 20 秒，范围为 1–60 秒。`campus_open_sso` 默认返回 `target_url` 供宿主在自己的浏览器分区打开，只有 `open_browser: true` 才打开业务页面到系统浏览器。隧道认证仍在官方 CAS 页面完成。 [MCP 生命周期](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle) · [MCP 工具](https://modelcontextprotocol.io/specification/2025-11-25/server/tools)

## 5. 验证门禁与实机验收标准

在仓库根目录运行 [`./scripts/check`](../scripts/check) 即可离线执行完整验证矩阵：
- Python 离线规划、路由验证器、特权安装器与 C++ 单元回归测试（`unittest discover -s tests`）
- Swift 控制面与协议核心测试（`swift test`）
- Safe Rust 单元测试、文档测试与 Clippy 零警告门禁（`cargo test --all-targets`、`cargo clippy --all-targets -- -D warnings`）

实机校园网与业务验收标准（离线与合成测试不替代本层）：
- **报账系统与校内办公**：官方 `SecureLink.app` 及后台守护进程全部退出，仅运行「荔连」（可与本机另一款联网软件共存），点击进入报账系统、办事大厅、内部网与 OA 完成校内单点登录并加载业务模块（只读核验）。
- **中外文学术数据库**：在不登录个人账号的前提下，从工作台访问中国知网、HeinOnline、Oxford Scholarship、Cambridge Core、北大法宝、Web of Science、Westlaw，页面显示机构归属为 **深圳大学（Shenzhen University）**；断开隧道后本机路由表与 `scutil --dns` 完整复原。

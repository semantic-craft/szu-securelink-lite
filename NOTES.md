状态: active

# szu-securelink

## 目标与授权

为深圳大学师生提供完全脱离官方 Electron 客户端（`com.wangsu.securelink`）的原生零信任客户端 **荔连（SZU SecureLink）**，用极低内存占用（空闲约 2.1–38 MB）替代约 680 MB 的官方进程树，并支持与本机另一款联网软件无冲突共存。

本机已获用户授权执行连接、断开、启动、退出与恢复验证；学校统一身份认证（CAS）由用户在系统默认浏览器完成，客户端不收集或存储明文密码。远端仓库为 `semantic-craft/szu-securelink-lite`。

## 当前事实（2026-12-30 · `v0.2.5`）

1. **三层架构、模块化 macOS 原生 AppKit 界面（零 SwiftUI）、零漂移回滚、AI 控制面与零依赖 stdio MCP 已完整落地并发布 `v0.2.5`**：
   - **桌面交互与热路径层（Pure Safe Rust + macOS 原生 AppKit）**：[`src/`](src/lib.rs) 按桌面、网络与更新职责分组（全部 `#![forbid(unsafe_code)]`，单文件 `<= 400` 行），包含原生工作台控制器 [`src/desktop/window.rs`](src/desktop/window.rs)、版本化 JSON 宿主契约 [`src/desktop/host_api.rs`](src/desktop/host_api.rs)、工作台状态持久化 [`src/desktop/preferences.rs`](src/desktop/preferences.rs)（`workbench-state.json` 原子保存 4 槽固定入口、分类折叠与自定义入口）、C ABI 宿主桥接 [`crates/host-macos`](crates/host-macos/src/lib.rs)、模块化 Objective-C++ 原生 AppKit 界面（[`SecureLinkNativeApp.mm`](platforms/macos/src/SecureLinkNativeApp.mm)、[`WorkbenchViewController.mm`](platforms/macos/src/WorkbenchViewController.mm)、[`DiagnosticsViewController.mm`](platforms/macos/src/DiagnosticsViewController.mm)、[`SettingsViewController.mm`](platforms/macos/src/SettingsViewController.mm)）、版本与 GitHub Releases 检查更新页 [`src/desktop/version_page.rs`](src/desktop/version_page.rs)、macOS 三态状态栏图标与 Dock 显隐控制 [`src/desktop/tray_bridge.rs`](src/desktop/tray_bridge.rs)、隧道监督状态机 [`src/tunnel_actor.rs`](src/tunnel_actor.rs)（支持 `1.1.x.x` 与 `10.6.0.0/15` 双网段、15 秒探活与唤醒重校、结构化失败回传）、只读校园网与代理共存诊断 [`src/campus_diag.rs`](src/campus_diag.rs)、本机 AI 代理 CLI 控制面与单实例 Unix domain socket 守护 [`src/agent_control.rs`](src/agent_control.rs)、零依赖原生 stdio MCP 服务 [`src/mcp_server.rs`](src/mcp_server.rs)、14 项深大常用服务与自定义入口 [`src/shortcuts.rs`](src/shortcuts.rs)，以及经属性测试验证的混淆编解码 [`src/network/confusion.rs`](src/network/confusion.rs)、流量整形 [`src/network/shaper.rs`](src/network/shaper.rs)、RFC 1035 DNS 解析 [`src/network/dns.rs`](src/network/dns.rs) 与控制策略分类器 [`src/network/ctrl.rs`](src/network/ctrl.rs)。
   - **控制面与 CAS 认证层（Pure Foundation Swift，零 SwiftUI 依赖）**：[`Sources/SecureLinkApp/`](Sources/SecureLinkApp/Main.swift)（`Main.swift`、`SessionModel.swift`、`EngineLocator.swift`）独立完成组织预配置、深大 CAS 浏览器回跳门禁（`securelink://`）、预认证、SDP `initConfig` 隧道配置拉取与 `--headless-tunnel-worker` 子进程编排；采用校内 DNS `192.168.247.6` 探活、有界建连退场等待、结构化 `FAILURE:` 诊断回传，并在 560 秒续期前轮询等待 `helper-executor` 完成拆路由退出。
   - **特权隧道与路由执行层（C++17 / Objective-C++）**：[`native/openvpn3-handshake/data_engine.mm`](native/openvpn3-handshake/data_engine.mm) 与 [`native/network-helper/`](native/network-helper/executor_main.mm) 通过 `LOCAL_PEERCRED` + `audit_token` + `CDHash` 校验建立 `utun` 接口、去重装填校内静态与 DNS `/32` 路由（避免与 `plan.dns_host_routes` 键位重叠导致 `record-drift`）、launchd 空闲 15 秒自动退出，并在断开或异常退出时原子回滚。
2. **实机业务与跨仓自动化已打通**：报账系统、内部网、OA 及中国知网、HeinOnline、Oxford、Cambridge、北大法宝、Web of Science、Westlaw 全部实测直达；外部本地脚本与自动化工作流可通过 `szu-securelink status/ensure/open-sso --json` 控制面接入，支持校园网内网直连自动切换与并发建连请求合并。

## 下一步

- 跟踪校园网长时间挂机、睡眠唤醒重连与网关策略变更场景。

## 导航

[技术架构与证据](docs/design.md) · [工程经验](lessons.md)

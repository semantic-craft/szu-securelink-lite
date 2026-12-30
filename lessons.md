# 项目教训

实现、评审或验收前阅读相关条目；用户纠正、返工或漏验暴露可复用教训后补记。
下方保留记录模板及已核实教训。

## 记录模板

复制下列模板新增条目，已有同类条目则更新原条。未知的提交、原因或验收结果明确写“待核实”。
同一事件的多次修复、测试重跑不增加复发次数；只统计有独立证据的再次发生。
记录保留可复用的原因与证据定位；凭据、私人资料及完整日志留在各自获准的位置。

```markdown
### <教训标题>

**<一句话说明下次应遵守的规则。>**

- 标签：<#验收 #凭据 #交接 这类跨项目归类词，1–3 个；`skills candidates` 按标签找跨项目同类教训。>
- 起因与后果：<触发条件、原因、用户可感知的影响；关联 issue 或引入提交，未知则写待核实。>
- 修复与证据：<修复提交或 PR、回归检查与实际验收证据；区分已验证和未验证的部分。>
- 正确做法（Done right）：<下次的具体做法；链接到防复发代码、检查或所属规范。>
- 验证点：<写明之后怎么核对这条已改到位（看哪个文件、跑什么命令、查什么结果）。>
- 复发记录：Seen <N>x (<YYYY-MM-DD, ...>)；<每次独立发生的证据；修复提交数与重试次数不计入。>
```

### 静态路由不得与 `plan.dns_host_routes` 重叠键位，且特权执行器不得在 launchd 空闲态无限常驻

**静态校内路由展开必须跳过已由 `plan.dns_host_routes` 拥有的 `/32` 路由，特权执行器在 launchd 模式下空闲 15 秒自动退出，且 Worker 失败必须通过结构化 `FAILURE:` 透传到 UI 与 CLI。**

- 标签：#事务漂移 #可靠性 #诊断
- 起因与后果：会话 `ec58644f` 排查发现四重叠加缺陷：① `vendor-static-routes.json` 含 `192.168.247.6/32` 与 `210.39.0.33/32`，覆盖了 `plan.dns_host_routes` 在事务表 `current[op.key]` 中的归属，导致每次拆路由必然报 `record-drift:operations[2/3]` 并滞留 `utun`；② `executor_main.mm` 阻塞 `accept` 无空闲超时，导致旧进程连续常驻多日，触发 `waitForExecutorTeardown` 每次首次建连空等 20 秒，且高频 heartbeat 撑大 `/var/log/szu-executor.log` 至 11 MiB；③ Worker 以空 `catch {}` 吞掉异常，导致 UI 与 CLI 无法呈现真实失败原因；④ `scripts/health-check` 二次查询 `status_daemon` 且运行 `lsregister -dump` 导致耗时 26 秒并触发两次超时。
- 修复与证据：[`native/network-helper/plan_ops.hpp`](native/network-helper/plan_ops.hpp) 与 [`scripts/network_plan.py`](scripts/network_plan.py) 在静态路由展开阶段过滤已由 DNS 主机路由覆盖的 CIDR；[`native/network-helper/executor_main.mm`](native/network-helper/executor_main.mm) 加入 launchd 15 秒 `poll` 空闲退出与匹配 `/var/log/szu-executor.log` inode 的安全截断；[`Sources/SecureLinkTransport/OpenVPN/OpenVPNDataSession.swift`](Sources/SecureLinkTransport/OpenVPN/OpenVPNDataSession.swift) 与 [`src/tunnel_actor.rs`](src/tunnel_actor.rs) 打通结构化 `FAILURE:` 分类、15 秒探活与唤醒重校、以及续期后 `WorkerActivated` 状态同步；[`scripts/health-check`](scripts/health-check) 复用单次查询并改用 `LSCopyDefaultHandlerForURLScheme`（耗时降至 0.16s）。离线测试矩阵全部通过；已安装的系统级 `/Library/PrivilegedHelperTools/local.szu.securelink.helper-executor` 需用户授权替换生效，真实校园网实机建连待用户环境复测。
- 正确做法（Done right）：差分测试（`tests/test_plan_ops.py` + `tunnel_transaction_test.mm`）校验静态路由与 DNS 路由互不抢占键位；`ControlBroker` 对齐连接代数防止旧断开事件提前中止新 `ensure`；`health-check` 遇 `launchctl` 超时须判 `unknown` 而非 `healthy`。
- 验证点：运行 `./scripts/check`、`deslop-please`、`python3 scripts/health-check`。
- 复发记录：Seen 1x（2026-12-30，`ec58644f` 会话排障取证 `/var/log/szu-executor.log` 与 `/var/log/szu-executor-journal.json`；2026-12-30 16:15 实机连断验收 `applied=147 removed=147 issues=0`，`utun14` 与 `szu.edu.cn` 补充 DNS 完整回滚且 15 秒空闲自动退出）。

### 子进程 stderr 读取严禁混用非抛出 `FileHandle.availableData` 与并发 `close()`，健康检查须校验引擎动态库依赖

**`PrivateEngineProcess` 读取子进程 `stderr` 必须使用可抛出 `read(upToCount:)` 并等 `DispatchGroup` 排空后再关闭句柄；`scripts/health-check` 检查 `executor-engine` 时必须同时跑 `otool -L` 校验非系统动态库存在。**

- 标签：#崩溃 #依赖 #健康检查
- 起因与后果：2026-12-11 Homebrew 将 `openssl` 升级为 `openssl@4` 并移除 `openssl@3`，导致已签名固定的 `executor-engine` 启动即因缺少 `/opt/homebrew/opt/openssl@3/lib/libssl.3.dylib` 触发 `dyld` `SIGABRT`；同时 [`PrivateEngineProcess.swift`](Sources/SecureLinkTransport/OpenVPN/PrivateEngineProcess.swift) 后台线程调用 ObjC `availableData` 与 `defer` 中的 `close()` 竞态抛出未捕获 `NSFileHandleOperationException`，导致 Worker 崩溃且来不及输出结构化 `FAILURE:`；旧版 `scripts/health-check` 仅查 `codesign` 未查 `otool -L`，误报 `engine-binary: healthy`。
- 修复与证据：[`PrivateEngineProcess.swift`](Sources/SecureLinkTransport/OpenVPN/PrivateEngineProcess.swift) 改为 `read(upToCount: 4096)` + `DispatchGroup` 等待排空后关闭；[`OpenVPNDataSession.swift`](Sources/SecureLinkTransport/OpenVPN/OpenVPNDataSession.swift) 将 `dyld` 缺库识别为固定安全诊断 `engine_dylib_missing`；[`scripts/health-check`](scripts/health-check) 增加 `otool -L` 动态库存在性检查。补装 keg-only `openssl@3` 后 `executor-engine --self-test` 通过，实机连断验收 `utun14` 成功（`network_ok: true`，`applied=147 removed=147 issues=0`）。
- 正确做法（Done right）：Foundation 管道读取统一使用 Swift 抛出式 `read(upToCount:)` 并在 `waitUntilExit()` 后汇合读取线程；凡健康检查涵盖原生二进制均需校验其非系统动态库路径。
- 验证点：运行 `python3 -m unittest tests/test_health_check.py` 与 `swift test --filter OpenVPNDataSessionTests`。
- 复发记录：Seen 1x（2026-12-30 16:10 实机验收暴露，见 `~/Library/Logs/DiagnosticReports/executor-engine-2026-12-30-161028.ips` 与 `szu-securelink-diagnostic-2026-12-30-161028.000.ips`）。

### 隧道状态同步必须以真实 `utun` 接口为准，严禁在路由装填窗口内用短超时看门狗杀进程或用乐观代数丢弃激活事件

**隧道激活以 `ifconfig utun<N>` 出现 `1.1.x.x --> 1.1.96.1` 为准，看门狗只做激活接管不做定时强杀，窗口层无条件采信 `TunnelActive` 并拒绝非连接态的迟到 `PHASE:`。**

- 标签：#状态机 #并发 #验收
- 起因与后果：用户两次反馈客户端卡在「正在连接中... 正在建立零信任网络隧道并同步深大内网路由与 DNS...」。取证 `/var/log/szu-executor.log` 与 Unified Log 发现四重叠加原因：① 官方 `helper-executor` 在 `utun4` 配置好 `1.1.96.100 --> 1.1.96.1`（`t = +0.25s`）后，顺序派生 133 次 `/sbin/route -n add` 耗时 `11.4s` 才把 `utun4` fd 交还给 `executor-engine`；② `App.swift` 在 `--headless-tunnel-worker` 模式下先阻塞 `504ms` 拉取 `getApplications`，且 `detail.didSet` 与 `setConnectionPhase` 重复打印 `PHASE:`，触发 3 个并发看门狗线程每秒跑 `ping -c 1 -t 1 1.1.96.1` 阻塞 Actor 队列，并在 `14s` 时调用 `run_auto_repair` 误杀刚建好的隧道；③ 子进程退出时 `setConnectionPhase` 在非 `.connecting` 状态补发 `PHASE:`，且 Rust 侧忽略 `stderr` EOF；④ `WorkbenchWindow` 乐观递增 `self.generation` 后用 `generation < self.generation` 丢弃了 Actor 发回的 `TunnelActive`。
- 修复与证据：[`Sources/SecureLinkApp/SessionModel.swift`](Sources/SecureLinkApp/SessionModel.swift)（原 `App.swift`，已移除旧 SwiftUI 并拆分为纯 Foundation `Main.swift`/`SessionModel.swift`/`EngineLocator.swift`）在 `--headless-tunnel-worker` 下跳过前置 `getApplications`、`onActive` 直接写 `FileHandle.standardError`、仅在 `status == .connecting` 时输出单次 `PHASE:`；[`src/tunnel_actor.rs`](src/tunnel_actor.rs) 引入 `ActorTunnelState` 与纯函数 `step_watchdog_tick`、用 `probe_connecting_campus_utun` 在 `utun` 挂载瞬间（`0.25s`）即判定激活、移除看门狗自动强杀并补齐 `stderr` EOF 收尾；[`src/desktop/window.rs`](src/desktop/window.rs) 无条件采信 `TunnelActive` 并限制 `ConnectingPhase` 仅在 `Connecting` 态生效。
- 正确做法（Done right）：跨进程状态机用显式枚举 [`ActorTunnelState`](src/tunnel_actor.rs) 建模，把状态迁移抽成纯函数 [`step_watchdog_tick`](src/tunnel_actor.rs) 并与 [`WorkbenchWindow::apply_session_event`](src/desktop/window.rs) 一起写回归测试（参见 [AGENTS.md](AGENTS.md) 规则表）。
- 验证点：运行 `cargo test --offline test_beginner_auto_connect_tray_pins_and_sparkle` 与 `cargo clippy --offline --all-targets -- -D warnings`，核对 `wc -l src/*.rs src/*/*.rs` 所有文件不超过 400 行。
- 复发记录：Seen 2x（2026-11-07 17:42、2026-11-07 18:49，均在 CAS 回跳后卡在「正在建立零信任网络隧道」）。

### macOS 26/27 状态栏图标（`NSStatusItem`）必须由 `.app` 主进程直接挂载，且桌面界面应采用原生 AppKit 控件与 `?` 气泡分离静态说明

**在 macOS 26/27 中必须在 `CFBundleExecutable` 主进程内通过 `tray-icon` 直接挂载 `NSStatusItem`，桌面设置与工作台采用原生 AppKit（`NSWindow` + `SettingsInfoTipButton`）将静态说明收进 `?` 气泡、行内副标题仅展示实时状态。**

- 标签：#UI #状态栏 #验收
- 起因与后果：① 初版菜单栏图标由辅助子进程创建，macOS 26/27 的 `MenuBarAgent` 仅渲染 `.app` 主可执行文件创建的 `NSStatusItem`，导致用户看不到右上角状态栏图标；② 自绘画布缺少 macOS 原生无障碍树与动态语义色，且把长篇静态解释直接堆在设置行内导致横向拥挤。
- 修复与证据：[`src/desktop/tray_bridge.rs`](src/desktop/tray_bridge.rs) 改用 `tray-icon` 在 `szu-securelink` 主线程同进程挂载 36×36 `@2x` 模板图标与 `NSMenu`；[`src/desktop/host_api.rs`](src/desktop/host_api.rs) 与 [`platforms/macos/src/SecureLinkNativeApp.mm`](platforms/macos/src/SecureLinkNativeApp.mm) 采用分层宿主契约与原生 AppKit 控件，并将静态说明收进 `SettingsInfoTipButton` `?` 气泡。
- 正确做法（Done right）：macOS 菜单栏状态项一律在主进程主线程挂载；静态配置行的 `inline_detail` 保持 `None`，通过单元测试 [`host_api_enforces_info_tip_separation_and_c_abi_roundtrip`](src/desktop/host_api.rs) 强制校验。
- 验证点：运行 `./scripts/check` 与 `cua-driver get_window_state` 核对原生 `AXWindow` 及 `AXMenuBarItem`。
- 复发记录：Seen 1x（2026-11-08）。

### 验收入口必须先向用户核对真实工作流（协议推断不能替代）

- 标签：#验收 #交接
- 起因与后果：早期验收反复打开协议层推断的登录地址，而非工作台「内部网」资源携带的真实业务入口，且多轮会话在等待浏览器回跳时超出了 5 分钟票据有效期。
- 修复与证据：通过 `/networkApi/gcable/getApplications` 核对工作台资源列表的真实跳转入口，并在 [`src/shortcuts.rs`](src/shortcuts.rs) 固化 13 项校内常用服务与图书馆中外文数据库入口。
- 正确做法（Done right）：① 涉及用户可感知入口的验收，先核对真实业务入口 URL，不以协议层端口推断替代；② 协调式实机验收只在用户就绪后发起，避免 5 分钟 CAS 票据超时。
- 验证点：以工作台服务卡片打开的 URL 与真实业务入口一致为准。
- 复发记录：Seen 1x（2026-11-06）。

### CBC解密不等于完整性验证

- 起因：初版用单字节密文扰动推断解密一定报错，测试反例说明这一假设不成立。
- 修复：显式校验PKCS#7所有填充字节；用确定性破坏填充的合成向量回归。CBC仍无消息认证，绝不将解密成功当作可信消息。
- 验证：`swift test` 的CipherTests；Seen 1x（2026-11-04）。


### 服务标志的实际类型须经实机核对

- 起因与后果：静态消费端把 userInfoCompletion 按真假处理，初版自行收紧为 Bool；真实 szu 应答为数字，导致合法 CAS 回跳停在 unsupported-response。
- 正确做法：将消费语义和服务实际类型分开记录；未知类型停止，通过仅含固定名称/类型的诊断定位，不落盘原始认证响应。整数非零仍走补资料/拒绝分支，不因兼容修复跳过检查。
- 验证：`CASPreAuthenticationTests` 的数字与拒绝分支，`AuthenticationReplyShapeTests` 的隐私回归。Seen 1x（2026-11-04）。


### 按传输分派后的数据形态核对契约

- 起因：官方接收层递归 parseJson，把 content 内的 JSON 字符串展开后才交给安全检查 handler；原生只参照 handler 的对象访问，导致真实安全结果被显示为 unknown。
- 修复：在已确认的 content/clientMessage 字段支持对象或一层 JSON 字符串，保留严格标量和错误检查；未知不默认健康，明确 enable=0 单独显示未启用。
- 验证：`PolicyObservationTests` 包装/直传等价、错误与未知回归。Seen 1x（2026-11-04）。

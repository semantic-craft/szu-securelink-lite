import Darwin
import Foundation
import os
import SecureLinkCore
import SecureLinkTransport

@MainActor final class SessionModel {
    private let headlessWorkerMode: Bool
    private let shortcutsFallbackURL: URL
    private let standardError: FileHandle
    private let backendSession = BackendAuthenticationSession()
    private var callbackGate = CASCallbackGate()
    private var awaitingCallback = false
    private var backendTask: Task<Void, Never>?
    private var activeDataSessionStop: (@Sendable () -> Void)?
    private(set) var workbenchResources: [BackendUrlResource] = []
    var status: TunnelStatus = .unavailable
    var detail = "" {
        didSet {
            if status == .connecting, detail != oldValue { emitWorkerLine("PHASE: \(detail)") }
        }
    }

    init(shortcutsFallbackURL: URL = EngineLocator.defaultShortcutsURL, headlessWorkerMode: Bool,
         standardError: FileHandle = .standardError) {
        self.shortcutsFallbackURL = shortcutsFallbackURL
        self.headlessWorkerMode = headlessWorkerMode
        self.standardError = standardError
    }

    private func emitWorkerLine(_ line: String) {
        guard headlessWorkerMode else { return }
        try? standardError.write(contentsOf: Data((line + "\n").utf8))
    }

    func startHeadlessWorkerIfRequested() {
        guard headlessWorkerMode, backendTask == nil else { return }
        Self.registerCallbackScheme()
        Task.detached { await self.readCommands() }
        callbackGate.begin()
        backendTask = Task {
            do {
                let url = try await BackendDiscovery.loginURL()
                try Task.checkCancellation()
                awaitingCallback = true
                emitWorkerLine("OPEN_URL: \(url.absoluteString)")
            } catch {
                callbackGate.cancel()
                backendSession.cancel()
                emitWorkerLine("DISCONNECTED: CAS 地址获取已取消、超时或未通过校验。")
                Darwin.exit(0)
            }
        }
    }

    func receiveCallback(_ url: URL) {
        guard awaitingCallback else { return }
        awaitingCallback = false
        do {
            let credential = try callbackGate.consume(url)
            guard backendSession.begin() else { return }
            backendTask = Task { await runSession(credential) }
        } catch {
            callbackGate.cancel()
            emitWorkerLine("DISCONNECTED: 回跳参数、组织或时限未通过验证；未向服务提交令牌。")
            Darwin.exit(0)
        }
    }

    func disconnectTunnel() {
        status = .disconnecting
        if let stop = activeDataSessionStop {
            activeDataSessionStop = nil
            stop()
            return
        }
        backendTask?.cancel()
        backendSession.cancel()
        callbackGate.cancel()
        if awaitingCallback {
            emitWorkerLine("DISCONNECTED: CAS 登录已取消。")
            Darwin.exit(0)
        }
    }

    private var nowMilliseconds: Int64 { Int64(Date().timeIntervalSince1970 * 1000) }

    private func runSession(_ credential: PendingCASCredential) async {
        var accepted = false
        var logout = "not-requested"
        var failure: OpenVPNDataSession.FailureDiagnostic?
        do {
            let support = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                                       appropriateFor: nil, create: true)
            let directory = support.appendingPathComponent("SZUSecureLink", isDirectory: true)
            let reply = try await BackendAuthenticator.authenticate(credential: credential, identityDirectory: directory)
            try Task.checkCancellation()
            reply.apply(to: backendSession, nowMilliseconds: nowMilliseconds)
            accepted = backendSession.state == .ready
            if accepted {
                failure = try await connect(identityDirectory: directory)
                status = .disconnecting
                logout = await logoutBackend()
            }
        } catch is CancellationError {
            logout = "cancelled"
            backendSession.cancel()
        } catch {
            backendSession.transportFailed()
        }
        reportSessionEnd(accepted: accepted, logout: logout, failure: failure, emit: emitWorkerLine)
        Darwin.exit(0)
    }

    func fetchConfiguration(_ attempt: BackendNetworkConfigurationAttempt) async throws -> BackendNetworkConfiguration {
        if headlessWorkerMode {
            let configuration = try await attempt.perform()
            try Task.checkCancellation()
            return configuration
        }
        let (configuration, collection) = try await attempt.performCollectingResources()
        try Task.checkCancellation()
        workbenchResources = collection.resources
        return configuration
    }

    private func connect(identityDirectory: URL) async throws -> OpenVPNDataSession.FailureDiagnostic? {
        let configuration: BackendNetworkConfiguration
        do {
            let attempt = try BackendNetworkConfigurationAttempt.prepare(
                from: backendSession, nowMilliseconds: nowMilliseconds, input: BackendNetworkInput(),
                identityDirectory: identityDirectory
            )
            configuration = try await fetchConfiguration(attempt)
        } catch let cancellation as CancellationError {
            throw cancellation
        } catch {
            return .configurationFailed
        }

        guard let engine = EngineLocator.locateDataSessionEngine() else {
            return OpenVPNDataSession.classifyFailure(receipt: nil, error: OpenVPNEvaluationError.unavailable,
                                                      lastEngineDiagnostic: nil)
        }
        status = .connecting
        detail = "正在建立零信任网络隧道并同步深大内网路由与 DNS..."
        let domains = EngineLocator.buildResolveDomains(workbenchResources: workbenchResources,
                                                        shortcutsFallbackURL: shortcutsFallbackURL)
        var hadVerifiedSession = false
        var transientRetriesUsed = 0
        var diagnostic = OSAllocatedUnfairLock(initialState: String?.none)
        defer { activeDataSessionStop = nil }
        do {
            try await OpenVPNDataSession.waitForInitialConnectTeardown()
            while true {
                try Task.checkCancellation()
                diagnostic = OSAllocatedUnfairLock(initialState: String?.none)
                let input = try BackendHandshakePreparation.prepare(
                    session: backendSession, configuration: configuration,
                    identityDirectory: identityDirectory, nowMilliseconds: nowMilliseconds
                )
                let receipt = try await performSession(input, engine: engine, domains: domains, diagnostic: diagnostic)
                activeDataSessionStop = nil
                try Task.checkCancellation()
                let delay: UInt64
                switch OpenVPNDataSession.nextHeadlessRenewalAction(
                    receipt: receipt, hadVerifiedSession: hadVerifiedSession,
                    transientRetriesUsed: transientRetriesUsed, isStillConnected: status == .connected
                ) {
                case .renewAfterNanoseconds(let wait):
                    hadVerifiedSession = true
                    transientRetriesUsed = 0
                    delay = wait
                case .retryTransientFailureAfterNanoseconds(let wait):
                    transientRetriesUsed += 1
                    delay = wait
                case .stop:
                    guard !receipt.verified else { return nil }
                    return OpenVPNDataSession.classifyFailure(receipt: receipt, error: nil,
                                                              lastEngineDiagnostic: diagnostic.withLock { $0 })
                }
                try await OpenVPNDataSession.waitForExecutorTeardown(maxPolls: 24, settleNanoseconds: delay)
            }
        } catch let cancellation as CancellationError {
            throw cancellation
        } catch {
            return OpenVPNDataSession.classifyFailure(receipt: nil, error: error,
                                                      lastEngineDiagnostic: diagnostic.withLock { $0 })
        }
    }

    private func performSession(_ input: OpenVPNHandshakeInput, engine: DataSessionEngineConfig,
                                domains: [String], diagnostic: OSAllocatedUnfairLock<String?>) async throws
        -> OpenVPNDataSession.Receipt {
        try await OpenVPNDataSession.perform(
            input, engine: engine.engine, socket: engine.socket, holdMs: engine.holdMs,
            pingPeer: engine.pingPeer, pingCount: engine.pingCount,
            digServer: engine.digServer, digName: engine.digName, resolveDomains: domains,
            onActive: { [weak self] active in
                // Rust must see readiness without waiting for the main actor.
                let line = "engine: active on \(active.interface) vip=\(active.virtualIPv4 ?? "192.168.240.1")\n"
                try? FileHandle.standardError.write(contentsOf: Data(line.utf8))
                Task { @MainActor in
                    if self?.status == .connecting { self?.status = .connected }
                }
            },
            onStopHandle: { [weak self] handle in
                Task { @MainActor in
                    guard let self, self.status != .disconnecting else { return }
                    self.activeDataSessionStop = handle
                }
            },
            onDiagnosticLine: { line in diagnostic.withLock { $0 = line } }
        )
    }

    private func logoutBackend() async -> String {
        defer { backendSession.cancel() }
        do {
            try Task.checkCancellation()
            let attempt = try BackendLogoutAttempt.prepare(from: backendSession, nowMilliseconds: nowMilliseconds)
            backendSession.cancel()
            let receipt = try await attempt.perform()
            try Task.checkCancellation()
            return receipt.userLogoutAccepted ? "accepted" : "rejected"
        } catch is CancellationError {
            return "cancelled"
        } catch {
            return Task.isCancelled ? "cancelled" : "failed"
        }
    }

    func reportSessionEnd(accepted: Bool, logout: String, failure: OpenVPNDataSession.FailureDiagnostic?,
                          emit: (String) -> Void) {
        status = .disconnected
        if !accepted {
            detail = "独立预认证尚未完成：\(backendSession.state.rawValue)。"
                + (EngineLocator.locateDataSessionEngine() == nil ? "本次未建立隧道。" : "")
        } else if logout == "cancelled" {
            detail = "会话已结束：零信任隧道已取消；退出结果：cancelled。"
        } else {
            if let failure { emit("FAILURE: \(failure.code) \(failure.summary)") }
            detail = "会话已结束：\(failure?.summary ?? "零信任隧道已验证")；退出结果：\(logout)。"
        }
        emit("DISCONNECTED: \(detail)")
    }
}

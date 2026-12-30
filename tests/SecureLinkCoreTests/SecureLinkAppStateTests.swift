import Foundation
import XCTest
@testable import SecureLinkApp
import SecureLinkTransport

@MainActor
final class SecureLinkAppStateTests: XCTestCase {
    func testMissingWorkerFlagPrintsUsageAndExits() throws {
        let process = Process()
        let products = Bundle(for: Self.self).bundleURL.deletingLastPathComponent()
        process.executableURL = products.appendingPathComponent("szu-securelink")
        let pipe = Pipe()
        process.standardError = pipe
        try process.run()
        process.waitUntilExit()

        XCTAssertEqual(process.terminationStatus, 64)
        let output = try pipe.fileHandleForReading.readToEnd()
        XCTAssertEqual(output, Data("usage: szu-securelink-diagnostic --headless-tunnel-worker\n".utf8))
    }

    func testHeadlessInitDoesNotCreateShortcutDirectory() {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let session = SessionModel(shortcutsFallbackURL: directory.appendingPathComponent("shortcuts.json"),
                                   headlessWorkerMode: true)
        XCTAssertTrue(session.workbenchResources.isEmpty)
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory.path))
    }

    func testPhaseOnlyEmitsChangedDetailsWhileConnecting() throws {
        let pipe = Pipe()
        let session = SessionModel(headlessWorkerMode: true, standardError: pipe.fileHandleForWriting)
        session.detail = "discovering"
        session.status = .connecting
        session.detail = "handshake"
        session.detail = "handshake"
        session.detail = "routes"
        session.status = .connected
        session.detail = "active"
        session.status = .disconnecting
        session.detail = "logout"
        session.status = .disconnected
        session.detail = "finished"

        try pipe.fileHandleForWriting.close()
        let output = try pipe.fileHandleForReading.readToEnd()
        XCTAssertEqual(output, Data("PHASE: handshake\nPHASE: routes\n".utf8))
    }

    func testFailurePrecedesDisconnectAndPreservesCause() {
        let session = SessionModel(headlessWorkerMode: true)
        session.status = .connecting
        var lines: [String] = []
        session.reportSessionEnd(accepted: true, logout: "accepted", failure: .configurationFailed) {
            lines.append($0)
        }
        XCTAssertEqual(session.status, .disconnected)
        XCTAssertEqual(lines, [
            "FAILURE: config_failed 拉取校园网零信任配置失败",
            "DISCONNECTED: 会话已结束：拉取校园网零信任配置失败；退出结果：accepted。"
        ])
    }

    func testVerifiedUnacceptedAndCancelledSessionsOnlyDisconnect() {
        let session = SessionModel(headlessWorkerMode: true)
        var lines: [String] = []
        session.reportSessionEnd(accepted: true, logout: "accepted", failure: nil) { lines.append($0) }
        XCTAssertEqual(lines, ["DISCONNECTED: 会话已结束：零信任隧道已验证；退出结果：accepted。"])

        lines.removeAll()
        session.reportSessionEnd(accepted: false, logout: "not-requested", failure: .configurationFailed) {
            lines.append($0)
        }
        XCTAssertEqual(lines, ["DISCONNECTED: \(session.detail)"])
        XCTAssertTrue(session.detail.contains("独立预认证尚未完成"))

        lines.removeAll()
        session.reportSessionEnd(accepted: true, logout: "cancelled", failure: .configurationFailed) {
            lines.append($0)
        }
        XCTAssertEqual(lines, ["DISCONNECTED: \(session.detail)"])
        XCTAssertTrue(session.detail.contains("cancelled"))
        XCTAssertFalse(session.detail.contains("已验证"))
    }

    func testResolveDomainsPrioritizesRedirectChainAndCapsValidUniqueHosts() {
        let hosts = ["EHALL.szu.edu.cn", "-bad.example.org", "bad..example.org", "h0.example.org"]
            + (0..<40).map { "h\($0).example.org" }
        let resources = hosts.map { BackendUrlResource(id: $0, name: $0, url: "https://\($0)/") }
        let missing = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let domains = EngineLocator.buildResolveDomains(
            workbenchResources: resources,
            shortcutsFallbackURL: missing,
            workbenchStateURL: missing
        )
        XCTAssertEqual(domains, [
            "www1.szu.edu.cn", "authserver.szu.edu.cn", "ehall.szu.edu.cn", "cwpt.szu.edu.cn",
            "oa.szu.edu.cn", "www.lib.szu.edu.cn", "idp.szu.edu.cn",
            "ezproxy.lib.szu.edu.cn", "accproxy.lib.szu.edu.cn"
        ] + (0..<23).map { "h\($0).example.org" })
    }

    func testResolveDomainsIncludesSavedShortcutWithEmptyWorkbench() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let url = directory.appendingPathComponent("shortcuts.json")
        let workbenchURL = directory.appendingPathComponent("workbench-state.json")
        let shortcut = try XCTUnwrap(CampusShortcuts.makeCustomShortcut(name: "Lab", url: "https://lab.example.org/"))
        CampusShortcuts.save([shortcut], to: url)
        let stateJSON = #"{"custom_shortcuts":[{"id":"custom-1","name":"Law","url":"https://law.szu.edu.cn/"}]}"#
        try stateJSON.write(to: workbenchURL, atomically: true, encoding: .utf8)
        let domains = EngineLocator.buildResolveDomains(
            workbenchResources: [],
            shortcutsFallbackURL: url,
            workbenchStateURL: workbenchURL
        )
        XCTAssertTrue(domains.contains("lab.example.org"))
        XCTAssertTrue(domains.contains("law.szu.edu.cn"))
    }
}

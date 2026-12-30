import Foundation
import Security
import SecureLinkTransport

struct DataSessionEngineConfig {
    let engine: URL
    let socket = "/var/run/local.szu.securelink.helper-executor"
    let holdMs = 560_000
    let pingPeer = "192.168.247.6"
    let pingCount = 3
    let digServer = "192.168.247.6"
    let digName = "cwpt.szu.edu.cn"
}

enum EngineLocator {
    static var defaultShortcutsURL: URL {
        let files = FileManager.default
        let base = files.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? files.temporaryDirectory
        return base.appendingPathComponent("SZUSecureLink/shortcuts.json")
    }

    static func locateDataSessionEngine() -> DataSessionEngineConfig? {
        let files = FileManager.default
        let bundle = Bundle.main
        let bin = bundle.executableURL?.deletingLastPathComponent()
        var candidates = [
            bin?.appendingPathComponent("executor-engine"),
            files.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support/szu-securelink/executor-engine"),
            bin?.appendingPathComponent("szu-openvpn3-data-engine"),
            bundle.resourceURL?.appendingPathComponent("szu-openvpn3-data-engine")
        ].compactMap { $0 }
        if bundle.bundleURL.pathExtension != "app" {
            let cwd = URL(fileURLWithPath: files.currentDirectoryPath)
            candidates.append(cwd.appendingPathComponent("out/executor-build/executor-engine"))
            candidates.append(cwd.appendingPathComponent("out/openvpn3/build/szu-openvpn3-data-engine"))
        }
        let executables = candidates.filter { files.isExecutableFile(atPath: $0.path) }
        guard let first = executables.first else { return nil }

        // Prefer the helper's pinned build. The helper still verifies the caller at connection time.
        let pin = "/Library/PrivilegedHelperTools/local.szu.securelink.helper-executor-engine.cdhash"
        if let expected = try? String(contentsOfFile: pin, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines),
           !expected.isEmpty, let match = executables.first(where: { cdhashHex(of: $0) == expected }) {
            return DataSessionEngineConfig(engine: match)
        }
        return DataSessionEngineConfig(engine: first)
    }

    private static func cdhashHex(of url: URL) -> String? {
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url as CFURL, SecCSFlags(), &code) == errSecSuccess,
              let code else { return nil }
        var info: CFDictionary?
        let flags = SecCSFlags(rawValue: kSecCSSigningInformation)
        guard SecCodeCopySigningInformation(code, flags, &info) == errSecSuccess,
              let dict = info as? [String: Any],
              let unique = dict[kSecCodeInfoUnique as String] as? Data else { return nil }
        return unique.map { String(format: "%02x", $0) }.joined()
    }

    static var defaultWorkbenchStateURL: URL {
        let files = FileManager.default
        let base = files.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? files.temporaryDirectory
        return base.appendingPathComponent("szu-securelink/workbench-state.json")
    }

    static func customShortcutHosts(from workbenchStateURL: URL) -> [String] {
        guard let data = try? Data(contentsOf: workbenchStateURL),
              let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let items = root["custom_shortcuts"] as? [[String: Any]] else {
            return []
        }
        return items.compactMap { item in
            guard let raw = item["url"] as? String,
                  let host = URL(string: raw)?.host?.lowercased(),
                  !host.isEmpty else { return nil }
            return host
        }
    }

    static func buildResolveDomains(
        workbenchResources: [BackendUrlResource],
        shortcutsFallbackURL: URL,
        workbenchStateURL: URL = defaultWorkbenchStateURL
    ) -> [String] {
        let redirectChain = [
            "www1.szu.edu.cn", "authserver.szu.edu.cn", "ehall.szu.edu.cn", "cwpt.szu.edu.cn",
            "oa.szu.edu.cn", "www.lib.szu.edu.cn", "idp.szu.edu.cn",
            "ezproxy.lib.szu.edu.cn", "accproxy.lib.szu.edu.cn"
        ]
        let shortcuts = CampusShortcuts.load(from: shortcutsFallbackURL)
        let hosts = redirectChain + BackendResources.extractHosts(from: workbenchResources)
            + customShortcutHosts(from: workbenchStateURL)
            + CampusShortcuts.extractHosts(from: shortcuts)
        var seen = Set<String>()
        var domains: [String] = []
        for host in hosts where OpenVPNDataSession.validQueryName(host) && seen.insert(host).inserted {
            domains.append(host)
            if domains.count == 32 { break }
        }
        return domains
    }
}

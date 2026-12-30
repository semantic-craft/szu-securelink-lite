import CoreServices
import Darwin
import Foundation

@main enum SecureLinkEntrypoint {
    @MainActor static func main() {
        guard CommandLine.arguments.contains("--headless-tunnel-worker") else {
            let usage = "usage: szu-securelink-diagnostic --headless-tunnel-worker\n"
            try? FileHandle.standardError.write(contentsOf: Data(usage.utf8))
            Darwin.exit(64)
        }
        let model = SessionModel(headlessWorkerMode: true)
        model.startHeadlessWorkerIfRequested()
        withExtendedLifetime(model) { RunLoop.main.run() }
    }
}

extension SessionModel {
    static func registerCallbackScheme() {
        let bundle = Bundle.main
        if bundle.bundleURL.pathExtension == "app" {
            let register = Process()
            register.executableURL = URL(fileURLWithPath:
                "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister")
            register.arguments = ["-f", bundle.bundleURL.path]
            if (try? register.run()) != nil { register.waitUntilExit() }
        }
        let bundleID = bundle.bundleIdentifier ?? "local.szu.securelink.preview"
        _ = LSSetDefaultHandlerForURLScheme("securelink" as CFString, bundleID as CFString)
    }

    nonisolated func readCommands() async {
        while let raw = readLine() {
            let line = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if line == "DISCONNECT" {
                await disconnectTunnel()
                break
            }
            if line.hasPrefix("CALLBACK ") {
                let value = line.dropFirst("CALLBACK ".count).trimmingCharacters(in: .whitespaces)
                if let url = URL(string: value) { await receiveCallback(url) }
            }
        }
    }
}

import Foundation

enum TestPaths {
    static let handshakeHelper = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent() // SecureLinkCoreTests
        .deletingLastPathComponent() // tests
        .deletingLastPathComponent() // package root
        .appendingPathComponent("out/openvpn3/build/szu-openvpn3-handshake")
}

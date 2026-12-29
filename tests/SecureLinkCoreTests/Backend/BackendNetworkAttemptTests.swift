import Foundation
import Security
import XCTest
import os
@testable import SecureLinkApp
@testable import SecureLinkCore
@testable import SecureLinkTransport

private final class NetworkAttemptProtocol: URLProtocol, @unchecked Sendable {
    static let configPath = "/networkApi/is/network/initConfig"
    static let applicationsPath = "/networkApi/gcable/getApplications"
    static let iv = Data(repeating: 9, count: 16)
    static let state = OSAllocatedUnfairLock(uncheckedState: (key: Optional<SecKey>.none, paths: [String]()))

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}

    override func startLoading() {
        do {
            let url = try XCTUnwrap(request.url)
            let key = try XCTUnwrap(Self.state.withLockUnchecked { state in
                state.paths.append(url.path)
                return state.key
            })
            let json: String
            switch url.path {
            case Self.configPath:
                json = #"{"returnCode":1,"content":{"networkConfig":{"clientConf":"dev+tun"}}}"#
            case Self.applicationsPath:
                json = #"{"returnCode":1,"content":{"applicationList":[{"id":"1","name":"Library","indexUrl":"https://library.example.org/"}]}}"#
            default:
                throw URLError(.unsupportedURL)
            }
            let secret = try XCTUnwrap(request.value(forHTTPHeaderField: "secret"))
            let wrapped = try XCTUnwrap(Data(base64Encoded: secret))
            let sessionKey = try XCTUnwrap(SecKeyCreateDecryptedData(key, .rsaEncryptionPKCS1, wrapped as CFData, nil))
            let cipher = try SessionCipher(key: sessionKey as Data, iv: Self.iv)
            let body = try cipher.encrypt(Data(json.utf8)).base64EncodedData()
            let response = try XCTUnwrap(HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil))
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: body)
            client?.urlProtocolDidFinishLoading(self)
        } catch {
            client?.urlProtocol(self, didFailWithError: error)
        }
    }
}

@MainActor
final class BackendNetworkAttemptTests: XCTestCase {
    func testOnlyInteractiveSessionFetchesApplicationsAfterConfiguration() async throws {
        let attributes: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: 2048]
        let key = try XCTUnwrap(SecKeyCreateRandomKey(attributes as CFDictionary, nil))
        let publicKey = try XCTUnwrap(SecKeyCopyPublicKey(key))
        let der = try XCTUnwrap(SecKeyCopyExternalRepresentation(publicKey, nil)) as Data
        let material = BackendPublicMaterial(publicDER: der, iv: NetworkAttemptProtocol.iv,
                                            certID: "fixture", locale: "zh_CN", emptyPasswordEnvelope: "fixture")
        let transport = URLSessionConfiguration.ephemeral
        transport.protocolClasses = [NetworkAttemptProtocol.self]
        defer { NetworkAttemptProtocol.state.withLockUnchecked { $0 = (nil, []) } }

        let session = BackendAuthenticationSession()
        session.begin()
        let reply = #"{"returnCode":1,"content":{"creditFlag":1,"username":"fixture","loginMessage":{"accessToken":"test","accessTokenExpire":5000,"refreshToken":"test","refreshTokenExpire":6000}}}"#
        session.receive(Data(reply.utf8), nowMilliseconds: 1000)

        for headless in [true, false] {
            NetworkAttemptProtocol.state.withLockUnchecked { $0 = (key, []) }
            let attempt = try BackendNetworkConfigurationAttempt.prepare(
                from: session, nowMilliseconds: 1000, input: BackendNetworkInput(deviceId: "device"),
                material: material, sessionConfiguration: transport
            )
            let model = SessionModel(headlessWorkerMode: headless)
            let configuration = try await model.fetchConfiguration(attempt)
            XCTAssertEqual(try configuration.evaluationInput(), Data("dev tun".utf8))
            let paths = NetworkAttemptProtocol.state.withLockUnchecked { $0.paths }
            if headless {
                XCTAssertEqual(paths, [NetworkAttemptProtocol.configPath])
                XCTAssertTrue(model.workbenchResources.isEmpty)
            } else {
                XCTAssertEqual(paths, [NetworkAttemptProtocol.configPath, NetworkAttemptProtocol.applicationsPath])
                XCTAssertEqual(model.workbenchResources, [
                    BackendUrlResource(id: "1", name: "Library", url: "https://library.example.org/")
                ])
            }
        }
    }
}

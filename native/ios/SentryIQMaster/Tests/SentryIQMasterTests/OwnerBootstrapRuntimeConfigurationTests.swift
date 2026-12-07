import CryptoKit
import XCTest
@testable import SentryIQMaster

final class OwnerBootstrapRuntimeConfigurationTests: XCTestCase {
    private func signer(
        keyID: String = "registry-root-1",
        role: String = "registry-anchor",
        algorithm: String = "ES256",
        publicKeyDER: Data? = nil
    ) -> RegistryAnchorSignerKey {
        let key = P256.Signing.PrivateKey()
        let prefix = Data(hex: "3059301306072a8648ce3d020106082a8648ce3d03010703420004")!
        return RegistryAnchorSignerKey(
            keyID: keyID,
            role: role,
            algorithm: algorithm,
            subjectPublicKeyInfoDER: publicKeyDER ?? (prefix + key.publicKey.x963Representation.dropFirst())
        )
    }


    private func continuitySigner(
        keyID: String = "continuity-response-1",
        publicKeyDER: Data? = nil
    ) -> OwnerContinuityResponseSignerKey {
        let key = P256.Signing.PrivateKey()
        let prefix = Data(hex: "3059301306072a8648ce3d020106082a8648ce3d03010703420004")!
        return OwnerContinuityResponseSignerKey(
            keyID: keyID,
            subjectPublicKeyInfoDER: publicKeyDER ?? (prefix + key.publicKey.x963Representation.dropFirst())
        )
    }

    func testAcceptsExplicitOwnerAndIndependentP256SignerPins() throws {
        let configuration = try OwnerBootstrapRuntimeConfiguration(
            expectedOwnerID: "owner-production-identifier",
            trustedSignerKeys: [signer()],
            continuityResponseSignerKeys: [continuitySigner()]
        )
        XCTAssertEqual(configuration.expectedOwnerID, "owner-production-identifier")
    }

    func testRejectsMissingOwnerOrSignerPins() {
        XCTAssertThrowsError(try OwnerBootstrapRuntimeConfiguration(
            expectedOwnerID: "",
            trustedSignerKeys: [signer()],
            continuityResponseSignerKeys: [continuitySigner()]
        ))
        XCTAssertThrowsError(try OwnerBootstrapRuntimeConfiguration(
            expectedOwnerID: "owner-1",
            trustedSignerKeys: [],
            continuityResponseSignerKeys: [continuitySigner()]
        ))
    }

    func testRejectsMissingOrDuplicateContinuityResponsePins() {
        XCTAssertThrowsError(try OwnerBootstrapRuntimeConfiguration(
            expectedOwnerID: "owner-1",
            trustedSignerKeys: [signer()],
            continuityResponseSignerKeys: []
        ))
        XCTAssertThrowsError(try OwnerBootstrapRuntimeConfiguration(
            expectedOwnerID: "owner-1",
            trustedSignerKeys: [signer()],
            continuityResponseSignerKeys: [continuitySigner(), continuitySigner()]
        ))
    }

    func testRejectsDuplicateSignerIDs() {
        XCTAssertThrowsError(try OwnerBootstrapRuntimeConfiguration(
            expectedOwnerID: "owner-1",
            trustedSignerKeys: [signer(), signer()],
            continuityResponseSignerKeys: [continuitySigner()]
        ))
    }

    func testRejectsWrongRoleOrAlgorithm() {
        XCTAssertThrowsError(try OwnerBootstrapRuntimeConfiguration(
            expectedOwnerID: "owner-1",
            trustedSignerKeys: [signer(role: "release-authorisation")],
            continuityResponseSignerKeys: [continuitySigner()]
        ))
        XCTAssertThrowsError(try OwnerBootstrapRuntimeConfiguration(
            expectedOwnerID: "owner-1",
            trustedSignerKeys: [signer(algorithm: "ES384")],
            continuityResponseSignerKeys: [continuitySigner()]
        ))
    }

    func testRejectsMalformedOrNonP256SubjectPublicKeyInfo() {
        XCTAssertThrowsError(try OwnerBootstrapRuntimeConfiguration(
            expectedOwnerID: "owner-1",
            trustedSignerKeys: [signer(publicKeyDER: Data([1, 2, 3]))],
            continuityResponseSignerKeys: [continuitySigner()]
        ))
        let p384 = P384.Signing.PrivateKey().publicKey.x963Representation
        let p384Prefix = Data(hex: "3076301006072a8648ce3d020106052b8104002203620004")!
        XCTAssertThrowsError(try OwnerBootstrapRuntimeConfiguration(
            expectedOwnerID: "owner-1",
            trustedSignerKeys: [signer(publicKeyDER: p384Prefix + p384.dropFirst())],
            continuityResponseSignerKeys: [continuitySigner()]
        ))
    }
}

private extension Data {
    init?(hex: String) {
        guard hex.count.isMultiple(of: 2) else { return nil }
        var bytes = [UInt8]()
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            guard let byte = UInt8(hex[index..<next], radix: 16) else { return nil }
            bytes.append(byte)
            index = next
        }
        self.init(bytes)
    }
}

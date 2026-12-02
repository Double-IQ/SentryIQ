import CryptoKit
import Foundation
import XCTest
@testable import SentryIQMaster

final class OwnerBootstrapApprovalContextTests: XCTestCase {
    private let ownerID = "owner-1"

    private func pem() -> String {
        let key = P256.Signing.PrivateKey()
        let prefix = Data(hex: "3059301306072a8648ce3d020106082a8648ce3d030107034200")!
        let der = prefix + key.publicKey.x963Representation
        return "-----BEGIN PUBLIC KEY-----\n" +
            der.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed]) +
            "-----END PUBLIC KEY-----"
    }

    private func prepared(
        rootPurpose: String = "release-authorisation",
        duplicateRoot: Bool = false,
        multipleRoots: Bool = false,
        revokeRoot: Bool = false,
        ownerID: String? = nil,
        bundleOwnerID: String? = nil,
        tamperDigest: Bool = false
    ) throws -> OwnerBootstrapHTTPClient.PreparedBootstrapState {
        let actualOwner = ownerID ?? self.ownerID
        let actualBundleOwner = bundleOwnerID ?? actualOwner
        let root: [String: Any] = [
            "kid": "release-root-1",
            "alg": "ES256",
            "public_key_pem": pem(),
            "purpose": rootPurpose
        ]
        var roots = [root]
        if duplicateRoot { roots.append(root) }
        if multipleRoots {
            roots.append([
                "kid": "release-root-2",
                "alg": "ES256",
                "public_key_pem": pem(),
                "purpose": "release-authorisation"
            ])
        }
        let bundle: [String: Any] = [
            "type": "SENTRYIQ-TRUST-BUNDLE",
            "owner_id": actualBundleOwner,
            "expires_at": "2026-12-01T00:00:00Z",
            "master_keyset": [
                "hardware_assurance": "secure-enclave",
                "signing": ["kid": "master-sign-1", "alg": "ES256", "public_key_pem": pem()],
                "key_agreement": ["kid": "master-agree-1", "alg": "ECDH-ES", "public_key_pem": pem()]
            ],
            "release_authorisation": ["keys": roots],
            "revocations": revokeRoot ? [[
                "kid": "release-root-1",
                "effective_at": "2026-11-01T00:00:00Z",
                "reason": "test revocation"
            ]] : []
        ]
        let bytes = try JSONSerialization.data(withJSONObject: bundle, options: [.sortedKeys])
        let digest = Data(SHA256.hash(data: bytes))
        let digestHex = digest.map { String(format: "%02x", $0) }.joined()
        let anchor = TrustRegistryAnchor(
            sequence: 1,
            bundleSHA256: digest,
            signedPayload: Data([1]),
            signature: Data(repeating: 0, count: 64),
            issuedAt: 1_800_000_000,
            expiresAt: 1_800_086_400,
            previousBundleSHA256: nil,
            ownerID: actualOwner,
            signerKeyID: "registry-root-1"
        )
        let snapshot = OwnerBootstrapHTTPClient.Snapshot(
            ownerID: actualOwner,
            sequence: "1",
            bundleSHA256: tamperDigest ? String(repeating: "0", count: 64) : digestHex,
            canonicalBundle: bytes,
            registryAnchorPayload: Data([1]),
            registryAnchorSignature: Data(repeating: 0, count: 64),
            tufMetadata: [:],
            csrfToken: "csrf"
        )
        return OwnerBootstrapHTTPClient.PreparedBootstrapState(
            snapshot: snapshot,
            anchor: anchor,
            cachedState: nil,
            verifiedTUFMetadata: [
                "root.json": Data([1]),
                "timestamp.json": Data([1]),
                "snapshot.json": Data([1]),
                "targets.json": Data([1])
            ]
        )
    }

    func testDerivesRoleBoundApprovalContextFromVerifiedBundle() throws {
        let context = try OwnerBootstrapApprovalContext.fromVerifiedCandidate(
            prepared(), rootKeyID: "release-root-1"
        )
        XCTAssertEqual(context.ownerIdentifier, ownerID)
        XCTAssertEqual(context.rootDetails.role, "release-authorisation")
        XCTAssertEqual(context.rootDetails.permittedPurpose, "release-authorisation")
        XCTAssertEqual(context.rootDetails.forbiddenPurposes, "Any purpose other than release-authorisation")
        XCTAssertEqual(context.rootDetails.candidateRootFingerprint.count, 64)
        XCTAssertEqual(context.bundleFingerprint.count, 64)
        XCTAssertEqual(context.deviceKeysetDigest.count, 64)
    }

    func testRejectsWrongRootPurpose() throws {
        XCTAssertThrowsError(try OwnerBootstrapApprovalContext.fromVerifiedCandidate(
            prepared(rootPurpose: "verifier-report"), rootKeyID: "release-root-1"
        ))
    }

    func testRejectsAmbiguousRootID() throws {
        XCTAssertThrowsError(try OwnerBootstrapApprovalContext.fromVerifiedCandidate(
            prepared(duplicateRoot: true), rootKeyID: "release-root-1"
        ))
    }

    func testRejectsOwnerOrBundleDigestSubstitution() throws {
        XCTAssertThrowsError(try OwnerBootstrapApprovalContext.fromVerifiedCandidate(
            prepared(bundleOwnerID: "other-owner"), rootKeyID: "release-root-1"
        ))
        XCTAssertThrowsError(try OwnerBootstrapApprovalContext.fromVerifiedCandidate(
            prepared(tamperDigest: true), rootKeyID: "release-root-1"
        ))
    }

    func testEnumeratesAllEligibleRootsForExplicitOwnerSelection() throws {
        let ids = try OwnerBootstrapApprovalContext.availableReleaseRootKeyIDs(
            in: prepared(multipleRoots: true)
        )
        XCTAssertEqual(ids, ["release-root-1", "release-root-2"])
    }

    func testDerivesSameMasterKeysetDigestForPendingAndAcceptedBundles() throws {
        let candidate = try prepared()
        let context = try OwnerBootstrapApprovalContext.fromVerifiedCandidate(
            candidate, rootKeyID: "release-root-1"
        )
        XCTAssertEqual(
            context.deviceKeysetDigest,
            try OwnerBootstrapApprovalContext.masterKeysetDigest(fromCanonicalBundle: candidate.snapshot.canonicalBundle)
        )
    }

    func testRejectsRevokedReleaseRoot() throws {
        XCTAssertThrowsError(try OwnerBootstrapApprovalContext.availableReleaseRootKeyIDs(
            in: prepared(revokeRoot: true)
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

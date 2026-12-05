import XCTest
import CryptoKit
@testable import SentryIQMaster

final class OwnerIdentityContinuityEnvelopeVerifierTests: XCTestCase {
    private func base64URL(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    private func signedEnvelope(
        privateKey: P256.Signing.PrivateKey,
        payload: Data,
        signerKeyID: String = "continuity-test-key"
    ) throws -> Data {
        var transcript = Data("SENTRYIQ-OWNER-IDENTITY-CONTINUITY-RESPONSE-V1\n".utf8)
        var length = UInt32(payload.count).bigEndian
        withUnsafeBytes(of: &length) { transcript.append(contentsOf: $0) }
        transcript.append(payload)
        let signature = try privateKey.signature(for: transcript).rawRepresentation
        let envelope: [String: String] = [
            "protocol": "SENTRYIQ-OWNER-IDENTITY-CONTINUITY-ENVELOPE-V1",
            "payload_base64url": base64URL(payload),
            "signer_kid": signerKeyID,
            "signature": base64URL(signature)
        ]
        return try JSONSerialization.data(withJSONObject: envelope, options: [.sortedKeys])
    }

    private func payload(ownerID: String = "owner-test-1", issuedAt: UInt64 = 10_000, expiresAt: UInt64 = 10_060) throws -> Data {
        let object: [String: Any] = [
            "protocol": "SENTRYIQ-OWNER-IDENTITY-CONTINUITY-V1",
            "owner_id": ownerID,
            "state": "UNINITIALIZED",
            "sequence": 1,
            "issued_at": issuedAt,
            "expires_at": expiresAt
        ]
        return try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
    }

    func testVerifiesPinnedSignerAndOwnerBoundUninitializedRecord() throws {
        let privateKey = P256.Signing.PrivateKey()
        let publicPEM = try P256PublicKeyEncoding.subjectPublicKeyInfoPEM(
            fromRawRepresentation: privateKey.publicKey.rawRepresentation
        )
        let verifier = OwnerIdentityContinuityEnvelopeVerifier(
            pinnedSignerKeys: ["continuity-test-key": publicPEM]
        )
        let envelope = try signedEnvelope(privateKey: privateKey, payload: payload())
        let record = try verifier.verify(
            envelopeData: envelope,
            expectedOwnerID: "owner-test-1",
            nowEpochSeconds: 10_010
        )
        XCTAssertEqual(record.state, .uninitialized)
        XCTAssertEqual(record.sequence, 1)
        XCTAssertEqual(record.ownerID, "owner-test-1")
    }

    func testRejectsWrongOwnerAndExpiredResponse() throws {
        let privateKey = P256.Signing.PrivateKey()
        let publicPEM = try P256PublicKeyEncoding.subjectPublicKeyInfoPEM(
            fromRawRepresentation: privateKey.publicKey.rawRepresentation
        )
        let verifier = OwnerIdentityContinuityEnvelopeVerifier(
            pinnedSignerKeys: ["continuity-test-key": publicPEM]
        )
        let envelope = try signedEnvelope(privateKey: privateKey, payload: payload())
        XCTAssertThrowsError(try verifier.verify(
            envelopeData: envelope,
            expectedOwnerID: "another-owner",
            nowEpochSeconds: 10_010
        ))
        XCTAssertThrowsError(try verifier.verify(
            envelopeData: envelope,
            expectedOwnerID: "owner-test-1",
            nowEpochSeconds: 10_061
        ))
    }

    func testRejectsTamperedPayloadAndUnknownSigner() throws {
        let privateKey = P256.Signing.PrivateKey()
        let publicPEM = try P256PublicKeyEncoding.subjectPublicKeyInfoPEM(
            fromRawRepresentation: privateKey.publicKey.rawRepresentation
        )
        let verifier = OwnerIdentityContinuityEnvelopeVerifier(
            pinnedSignerKeys: ["continuity-test-key": publicPEM]
        )
        let valid = try signedEnvelope(privateKey: privateKey, payload: payload())
        var envelope = try XCTUnwrap(JSONSerialization.jsonObject(with: valid) as? [String: String])
        envelope["payload_base64url"] = base64URL(try payload(ownerID: "attacker"))
        let tampered = try JSONSerialization.data(withJSONObject: envelope, options: [.sortedKeys])
        XCTAssertThrowsError(try verifier.verify(
            envelopeData: tampered,
            expectedOwnerID: "owner-test-1",
            nowEpochSeconds: 10_010
        ))

        let unknownSigner = try signedEnvelope(privateKey: privateKey, payload: payload(), signerKeyID: "unknown")
        XCTAssertThrowsError(try verifier.verify(
            envelopeData: unknownSigner,
            expectedOwnerID: "owner-test-1",
            nowEpochSeconds: 10_010
        ))
    }

    func testRejectsSequenceRollback() throws {
        let privateKey = P256.Signing.PrivateKey()
        let publicPEM = try P256PublicKeyEncoding.subjectPublicKeyInfoPEM(
            fromRawRepresentation: privateKey.publicKey.rawRepresentation
        )
        let verifier = OwnerIdentityContinuityEnvelopeVerifier(
            pinnedSignerKeys: ["continuity-test-key": publicPEM]
        )
        let envelope = try signedEnvelope(privateKey: privateKey, payload: payload())
        XCTAssertThrowsError(try verifier.verify(
            envelopeData: envelope,
            expectedOwnerID: "owner-test-1",
            nowEpochSeconds: 10_010,
            minimumSequence: 2
        ))
    }
}

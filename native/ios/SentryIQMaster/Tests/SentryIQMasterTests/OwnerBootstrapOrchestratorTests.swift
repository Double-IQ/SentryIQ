import XCTest
@testable import SentryIQMaster

final class OwnerBootstrapOrchestratorTests: XCTestCase {
    private let now: UInt64 = 1_800_000_000
    private let digest = String(repeating: "a", count: 64)
    private var challengeBytes: Data { Data((0..<32).map { UInt8($0) }) }
    private var challengeValue: String {
        challengeBytes.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    private func snapshot(bundleSHA256: String? = nil) -> OwnerBootstrapHTTPClient.Snapshot {
        OwnerBootstrapHTTPClient.Snapshot(
            ownerID: "owner-1",
            sequence: "1",
            bundleSHA256: bundleSHA256 ?? digest,
            canonicalBundle: Data([1, 2, 3]),
            registryAnchorPayload: Data([4]),
            registryAnchorSignature: Data(repeating: 0, count: 64),
            tufMetadata: ["root.json": Data([1])],
            csrfToken: "csrf"
        )
    }

    private func challenge(
        bundleSHA256: String? = nil,
        purpose: String = "bootstrap-release-root",
        bytes: Data? = nil,
        value: String? = nil,
        expiresAt: UInt64? = nil
    ) -> OwnerBootstrapHTTPClient.Challenge {
        OwnerBootstrapHTTPClient.Challenge(
            value: value ?? challengeValue,
            bytes: bytes ?? challengeBytes,
            purpose: purpose,
            bundleSHA256: bundleSHA256 ?? digest,
            expiresAt: expiresAt ?? now + 300
        )
    }

    func testAcceptsChallengeBoundToExactBundleWithinFiveMinutes() throws {
        XCTAssertNoThrow(try OwnerBootstrapOrchestrator.requireChallengeBinding(
            snapshot: snapshot(), challenge: challenge(), now: now
        ))
    }

    func testRejectsDifferentBundle() {
        XCTAssertThrowsError(try OwnerBootstrapOrchestrator.requireChallengeBinding(
            snapshot: snapshot(),
            challenge: challenge(bundleSHA256: String(repeating: "b", count: 64)),
            now: now
        ))
    }

    func testRejectsWrongPurpose() {
        XCTAssertThrowsError(try OwnerBootstrapOrchestrator.requireChallengeBinding(
            snapshot: snapshot(), challenge: challenge(purpose: "other"), now: now
        ))
    }

    func testRejectsExpiredAndOverlongChallenges() {
        XCTAssertThrowsError(try OwnerBootstrapOrchestrator.requireChallengeBinding(
            snapshot: snapshot(), challenge: challenge(expiresAt: now), now: now
        ))
        XCTAssertThrowsError(try OwnerBootstrapOrchestrator.requireChallengeBinding(
            snapshot: snapshot(), challenge: challenge(expiresAt: now + 301), now: now
        ))
    }

    func testRejectsChallengeBytesThatDoNotMatchEncodedValue() {
        XCTAssertThrowsError(try OwnerBootstrapOrchestrator.requireChallengeBinding(
            snapshot: snapshot(),
            challenge: challenge(bytes: Data(repeating: 0x7f, count: 32)),
            now: now
        ))
    }

    func testRejectsMalformedBundleDigest() {
        XCTAssertThrowsError(try OwnerBootstrapOrchestrator.requireChallengeBinding(
            snapshot: snapshot(bundleSHA256: "invalid"),
            challenge: challenge(),
            now: now
        ))
    }
    private func proof(
        bundleFingerprint: String? = nil,
        purpose: String = "bootstrap-release-root",
        challenge: Data? = nil,
        expiresAt: UInt64? = nil
    ) -> OwnerFingerprintApprovalCeremony.ApprovalProof {
        OwnerFingerprintApprovalCeremony.ApprovalProof(
            bundleFingerprint: bundleFingerprint ?? digest,
            rootRole: "release-authorisation",
            rootKeyID: "release-root-1",
            rootFingerprint: String(repeating: "b", count: 64),
            deviceKeysetDigest: String(repeating: "c", count: 64),
            purpose: purpose,
            challenge: challenge ?? challengeBytes,
            expiresAt: expiresAt ?? now + 300,
            signature: Data([1])
        )
    }

    func testAcceptsProofBoundToExactIssuedChallenge() throws {
        XCTAssertNoThrow(try OwnerBootstrapOrchestrator.requireProofBinding(
            challenge: challenge(), proof: proof()
        ))
    }

    func testRejectsProofBoundToDifferentChallengeBytes() {
        XCTAssertThrowsError(try OwnerBootstrapOrchestrator.requireProofBinding(
            challenge: challenge(),
            proof: proof(challenge: Data(repeating: 0x7f, count: 32))
        ))
    }

    func testRejectsProofForDifferentBundlePurposeOrExpiry() {
        XCTAssertThrowsError(try OwnerBootstrapOrchestrator.requireProofBinding(
            challenge: challenge(),
            proof: proof(bundleFingerprint: String(repeating: "d", count: 64))
        ))
        XCTAssertThrowsError(try OwnerBootstrapOrchestrator.requireProofBinding(
            challenge: challenge(), proof: proof(purpose: "other")
        ))
        XCTAssertThrowsError(try OwnerBootstrapOrchestrator.requireProofBinding(
            challenge: challenge(), proof: proof(expiresAt: now + 299)
        ))
    }

}

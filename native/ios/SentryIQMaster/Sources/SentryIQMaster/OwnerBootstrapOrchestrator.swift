import Foundation

/// Coordinates the native first-run bootstrap sequence on iOS.
///
/// The trust store must already be constructed with the independently pinned
/// owner ID and registry signer key(s). Values from the bootstrap response are
/// never used to create those pins. Trust is persisted only after the server
/// accepts the one-use owner signature and returns a valid receipt.
public final class OwnerBootstrapOrchestrator {
    public enum StartResult {
        case alreadyTrusted(OwnerBootstrapHTTPClient.VerifiedBootstrapState)
        case awaitingOwnerApproval(
            prepared: OwnerBootstrapHTTPClient.PreparedBootstrapState,
            challenge: OwnerBootstrapHTTPClient.Challenge
        )
    }

    public enum OrchestrationError: Error {
        case invalidChallengeBinding
        case invalidProofBinding
    }

    private let client: OwnerBootstrapHTTPClient
    private let trustStore: ProtectedTrustStateStore

    public init(client: OwnerBootstrapHTTPClient, trustStore: ProtectedTrustStateStore) {
        self.client = client
        self.trustStore = trustStore
    }

    /// Fetches and verifies the signed registry/TUF state, then issues a
    /// challenge bound to that exact candidate bundle.
    public func begin(completion: @escaping (Result<StartResult, Error>) -> Void) {
        client.fetchAndVerifyTUFState(using: trustStore) { [client] result in
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(.alreadyAccepted(let verified)):
                completion(.success(.alreadyTrusted(verified)))
            case .success(.approvalRequired(let prepared)):
                client.issueChallenge(csrfToken: prepared.snapshot.csrfToken) { challengeResult in
                    completion(challengeResult.flatMap { challenge in
                        do {
                            try Self.requireChallengeBinding(
                                snapshot: prepared.snapshot,
                                challenge: challenge
                            )
                            return .success(.awaitingOwnerApproval(
                                prepared: prepared,
                                challenge: challenge
                            ))
                        } catch {
                            return .failure(error)
                        }
                    })
                }
            }
        }
    }

    /// Accepts only the approval proof produced for this pending challenge.
    /// The HTTP client persists protected state only after a valid server receipt.
    public func complete(
        prepared: OwnerBootstrapHTTPClient.PreparedBootstrapState,
        challenge: OwnerBootstrapHTTPClient.Challenge,
        proof: OwnerFingerprintApprovalCeremony.ApprovalProof,
        completion: @escaping (Result<OwnerBootstrapHTTPClient.VerifiedBootstrapState, Error>) -> Void
    ) {
        do {
            try Self.requireChallengeBinding(snapshot: prepared.snapshot, challenge: challenge)
            try Self.requireProofBinding(challenge: challenge, proof: proof)
            let transportProof = OwnerBootstrapHTTPClient.ApprovalProof(
                challenge: challenge.value,
                bundleSHA256: proof.bundleFingerprint,
                rootRole: proof.rootRole,
                rootKeyID: proof.rootKeyID,
                rootFingerprint: proof.rootFingerprint,
                deviceKeysetDigest: proof.deviceKeysetDigest,
                purpose: proof.purpose,
                signature: proof.signature
            )
            client.submitApproval(
                transportProof,
                challenge: challenge,
                csrfToken: prepared.snapshot.csrfToken,
                preparedState: prepared,
                using: trustStore
            ) { result in
                completion(result.map { $0.1 })
            }
        } catch {
            completion(.failure(error))
        }
    }

    static func requireProofBinding(
        challenge: OwnerBootstrapHTTPClient.Challenge,
        proof: OwnerFingerprintApprovalCeremony.ApprovalProof
    ) throws {
        guard proof.challenge == challenge.bytes,
              proof.bundleFingerprint == challenge.bundleSHA256,
              proof.purpose == challenge.purpose,
              proof.expiresAt == challenge.expiresAt else {
            throw OrchestrationError.invalidProofBinding
        }
    }
    static func requireChallengeBinding(
        snapshot: OwnerBootstrapHTTPClient.Snapshot,
        challenge: OwnerBootstrapHTTPClient.Challenge,
        now: UInt64 = UInt64(Date().timeIntervalSince1970)
    ) throws {
        guard snapshot.bundleSHA256.range(
            of: "^[a-f0-9]{64}$",
            options: .regularExpression
        ) != nil,
        challenge.bundleSHA256 == snapshot.bundleSHA256,
        challenge.purpose == "bootstrap-release-root",
        challenge.value.range(
            of: "^[A-Za-z0-9_-]{43}$",
            options: .regularExpression
        ) != nil,
        challenge.bytes.count == 32,
        Data(base64URL: challenge.value) == challenge.bytes,
        challenge.expiresAt > now,
        challenge.expiresAt - now <= 300 else {
            throw OrchestrationError.invalidChallengeBinding
        }
    }
}

private extension Data {
    init?(base64URL value: String) {
        var base64 = value
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = base64.count % 4
        if remainder != 0 {
            base64 += String(repeating: "=", count: 4 - remainder)
        }
        self.init(base64Encoded: base64)
    }
}

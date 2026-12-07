import CryptoKit
import Foundation
import LocalAuthentication

/// Narrow seam for deterministic coordinator lifecycle tests; production uses Secure Enclave.
protocol OwnerMasterIdentityKeyStore {
    func lifecycleKeysetStatus() -> MasterKeysetStatus
    func loadExisting() throws -> MasterPublicKeySet
    func createInitialMasterKeyset() throws -> MasterPublicKeySet
    func proveReservationChallenge(_ challenge: Data, keyset: MasterPublicKeySet) throws -> Data
}

extension SecureEnclaveMasterKeyStore: OwnerMasterIdentityKeyStore {
    func lifecycleKeysetStatus() -> MasterKeysetStatus {
        lifecycleKeysetStatus(context: nil)
    }

    func loadExisting() throws -> MasterPublicKeySet {
        try loadExisting(context: nil)
    }

    func createInitialMasterKeyset() throws -> MasterPublicKeySet {
        try createInitialMasterKeyset(context: nil)
    }

    func proveReservationChallenge(_ challenge: Data, keyset: MasterPublicKeySet) throws -> Data {
        try proveReservationChallenge(challenge, keyset: keyset, context: LAContext())
    }
}

/// Result of an explicit first-run master identity setup or read-only inspection.
public struct OwnerMasterIdentitySetupResult {
    public let keyset: MasterPublicKeySet
    public let signingSPKIFingerprint: String
    public let agreementSPKIFingerprint: String
    public let deviceKeysetDigest: String
    /// ES256 proof over the server reservation challenge; not hardware attestation.
    public let reservationProof: Data?
}

/// Consuming-app API for the separate owner-start ceremony (Phase 3.2).
///
/// The app must obtain an explicit owner action before calling
/// createAfterExplicitOwnerAction(). This coordinator never creates keys from
/// init, inspection, restore, or bootstrap callbacks.
public final class OwnerMasterIdentitySetupCoordinator {
    public struct ConfirmationToken {
        fileprivate let nonce: UUID
        fileprivate let intent: String
        fileprivate let expiresAtEpochSeconds: UInt64
    }

    public enum SetupError: Error {
        case identityAlreadyExists
        case invalidOrExpiredConfirmation
        case identityIncompleteOrRecoveryRequired
        case identityContinuityNotEstablished
        case trustStateAlreadyExists
        case invalidPublicKeyMaterial
        case activationReceiptMismatch
    }

    private let keyStore: any OwnerMasterIdentityKeyStore
    private let tokenLock = NSLock()
    private var issuedTokens: [UUID: UInt64] = [:]
    var outstandingConfirmationCount: Int {
        tokenLock.lock()
        defer { tokenLock.unlock() }
        return issuedTokens.count
    }

    public init(keyStore: SecureEnclaveMasterKeyStore = SecureEnclaveMasterKeyStore()) {
        self.keyStore = keyStore
    }

    init(testKeyStore: any OwnerMasterIdentityKeyStore) {
        self.keyStore = testKeyStore
    }

    /// Read-only inspection; never creates, repairs or replaces identity.
    public func inspectExistingIdentity() throws -> OwnerMasterIdentitySetupResult? {
        switch keyStore.lifecycleKeysetStatus() {
        case .absent:
            return nil
        case .incomplete:
            throw SetupError.identityIncompleteOrRecoveryRequired
        case .complete:
            return try makeResult(try keyStore.loadExisting())
        }
    }

    /// Call only from the positive action in the consuming app's owner-confirmation UI.
    public func issueConfirmationTokenAfterOwnerAction() -> ConfirmationToken {
        issueConfirmationToken(nowEpochSeconds: UInt64(Date().timeIntervalSince1970))
    }

    func issueConfirmationToken(nowEpochSeconds: UInt64) -> ConfirmationToken {
        let token = ConfirmationToken(
            nonce: UUID(),
            intent: "SENTRYIQ-MASTER-IDENTITY-SETUP-V1",
            expiresAtEpochSeconds: nowEpochSeconds + 60
        )
        tokenLock.lock()
        // Bound abandoned owner-confirmation attempts in process memory.
        issuedTokens = issuedTokens.filter { $0.value > nowEpochSeconds }
        if issuedTokens.count >= 32, let oldest = issuedTokens.min(by: { $0.value < $1.value })?.key {
            issuedTokens.removeValue(forKey: oldest)
        }
        issuedTokens[token.nonce] = token.expiresAtEpochSeconds
        tokenLock.unlock()
        return token
    }

    func consumeConfirmationToken(_ token: ConfirmationToken, nowEpochSeconds: UInt64) throws {
        tokenLock.lock()
        let issuedExpiry = issuedTokens.removeValue(forKey: token.nonce)
        tokenLock.unlock()
        guard token.intent == "SENTRYIQ-MASTER-IDENTITY-SETUP-V1",
              issuedExpiry == token.expiresAtEpochSeconds,
              nowEpochSeconds < token.expiresAtEpochSeconds else {
            throw SetupError.invalidOrExpiredConfirmation
        }
    }

    /// Creation requires a process-local, short-lived, single-use token from the owner UI.
    public func createAfterOwnerConfirmation(
        token: ConfirmationToken,
        identityContinuity: IdentityContinuityStatus,
        trustStateStore: ProtectedTrustStateStore,
        reservationChallenge: Data
    ) throws -> OwnerMasterIdentitySetupResult {
        try consumeConfirmationToken(token, nowEpochSeconds: UInt64(Date().timeIntervalSince1970))
        try validateIdentityContinuity(identityContinuity)
        guard reservationChallenge.count == 32 else { throw SetupError.invalidPublicKeyMaterial }
        let trustStatePresent = try trustStateStore.hasStoredStateMaterial()
        guard !trustStatePresent else { throw SetupError.trustStateAlreadyExists }
        try validateKeysetStatusBeforeCreation(keyStore.lifecycleKeysetStatus())
        let keyset = try keyStore.createInitialMasterKeyset()
        let proof = try keyStore.proveReservationChallenge(reservationChallenge, keyset: keyset)
        return try makeResult(keyset, reservationProof: proof)
    }

    /// Produces the server activation request body for this exact reserved keyset.
    /// The signature proves possession of the Secure Enclave signing key; it is not
    /// Apple hardware attestation and the server must not infer attestation from it.
    public func activationProof(for result: OwnerMasterIdentitySetupResult) throws -> [String: Any] {
        guard let signature = result.reservationProof,
              signature.count == 64,
              result.keyset.hardwareAssurance == "secure-enclave",
              result.deviceKeysetDigest.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil else {
            throw SetupError.invalidPublicKeyMaterial
        }
        return [
            "proof_kind": "ios-reservation-signature",
            "signing_public_key_pem": result.keyset.signing.publicKeyPEM,
            "agreement_public_key_pem": result.keyset.keyAgreement.publicKeyPEM,
            "reservation_signature": Self.base64URL(signature),
            "hardware_assurance": "secure-enclave",
            "device_keyset_digest": result.deviceKeysetDigest
        ]
    }

    /// Submits the setup proof and returns success only after the HTTP client has
    /// verified the signed server envelope and this coordinator has matched its
    /// ACTIVE receipt to the exact keyset produced by this ceremony.
    public func activate(
        setupResult: OwnerMasterIdentitySetupResult,
        reservationID: String,
        csrfToken: String,
        continuityClient: OwnerIdentityContinuityHTTPClient,
        completion: @escaping (Result<VerifiedOwnerIdentityContinuityRecord, Error>) -> Void
    ) {
        do {
            let proof = try activationProof(for: setupResult)
            continuityClient.activate(
                reservationID: reservationID,
                proof: proof,
                csrfToken: csrfToken
            ) { [weak self] result in
                switch result {
                case .failure(let error):
                    completion(.failure(error))
                case .success(let record):
                    guard let self, self.activationReceiptMatches(record, setupResult: setupResult) else {
                        completion(.failure(SetupError.activationReceiptMismatch))
                        return
                    }
                    completion(.success(record))
                }
            }
        } catch {
            completion(.failure(error))
        }
    }

    /// An identity is ACTIVE only when the signed receipt matches both exact SPKIs
    /// and the cross-platform keyset digest created by this setup result.
    public func activationReceiptMatches(
        _ record: VerifiedOwnerIdentityContinuityRecord,
        setupResult: OwnerMasterIdentitySetupResult
    ) -> Bool {
        guard record.state == .active,
              let activation = record.activation,
              activation.signingSPKIHash == setupResult.signingSPKIFingerprint,
              activation.agreementSPKIHash == setupResult.agreementSPKIFingerprint,
              activation.keysetHash == setupResult.deviceKeysetDigest,
              activation.assurance == "secure-enclave",
              activation.activatedAt > 0 else {
            return false
        }
        return true
    }

    private static func base64URL(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// Pure lifecycle gate shared by the creation path and deterministic tests.
    /// A complete identity is never treated as a first-run opportunity.
    func validateKeysetStatusBeforeCreation(_ status: MasterKeysetStatus) throws {
        switch status {
        case .absent:
            return
        case .complete:
            throw SetupError.identityAlreadyExists
        case .incomplete:
            throw SetupError.identityIncompleteOrRecoveryRequired
        }
    }

    /// Shared gate exposed internally so tests can verify the positive first-run case
    /// without generating real Secure Enclave keys on a device.
    func validateIdentityContinuity(_ identityContinuity: IdentityContinuityStatus) throws {
        guard identityContinuity == .neverInitialized else {
            throw SetupError.identityContinuityNotEstablished
        }
    }

    private func makeResult(
        _ keyset: MasterPublicKeySet,
        reservationProof: Data? = nil
    ) throws -> OwnerMasterIdentitySetupResult {
        guard let signingDER = try? P256PublicKeyEncoding.subjectPublicKeyInfoDER(
            fromPEM: keyset.signing.publicKeyPEM
        ),
        let agreementDER = try? P256PublicKeyEncoding.subjectPublicKeyInfoDER(
            fromPEM: keyset.keyAgreement.publicKeyPEM
        ),
        let digest = keyset.deviceKeysetDigest else {
            throw SetupError.invalidPublicKeyMaterial
        }
        let signingFingerprint = Data(SHA256.hash(data: signingDER))
            .map { String(format: "%02x", $0) }.joined()
        let agreementFingerprint = Data(SHA256.hash(data: agreementDER))
            .map { String(format: "%02x", $0) }.joined()
        return OwnerMasterIdentitySetupResult(
            keyset: keyset,
            signingSPKIFingerprint: signingFingerprint,
            agreementSPKIFingerprint: agreementFingerprint,
            deviceKeysetDigest: digest,
            reservationProof: reservationProof
        )
    }
}

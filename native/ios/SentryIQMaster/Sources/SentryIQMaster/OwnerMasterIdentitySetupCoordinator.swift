import CryptoKit
import Foundation

/// Result of an explicit first-run master identity setup or read-only inspection.
public struct OwnerMasterIdentitySetupResult {
    public let keyset: MasterPublicKeySet
    public let signingSPKIFingerprint: String
    public let agreementSPKIFingerprint: String
    public let deviceKeysetDigest: String
}

/// Consuming-app API for the separate owner-start ceremony (Phase 3.2).
///
/// The app must obtain an explicit owner action before calling
/// createAfterExplicitOwnerAction(). This coordinator never creates keys from
/// init, inspection, restore, or bootstrap callbacks.
public final class OwnerMasterIdentitySetupCoordinator {
    public enum SetupError: Error {
        case identityAlreadyExists
        case identityIncompleteOrRecoveryRequired
        case identityContinuityNotEstablished
        case trustStateAlreadyExists
        case invalidPublicKeyMaterial
    }

    private let keyStore: SecureEnclaveMasterKeyStore

    public init(keyStore: SecureEnclaveMasterKeyStore = SecureEnclaveMasterKeyStore()) {
        self.keyStore = keyStore
    }

    /// Read-only inspection; never creates, repairs or replaces identity.
    public func inspectExistingIdentity() throws -> OwnerMasterIdentitySetupResult? {
        switch keyStore.lifecycleKeysetStatus() {
        case .absent:
            return nil
        case .incomplete:
            throw SetupError.identityIncompleteOrRecoveryRequired
        case .complete:
            return try makeResult(keyStore.loadExisting())
        }
    }

    /// Call only after the consuming app has obtained a distinct explicit owner confirmation.
    public func createAfterExplicitOwnerAction(
        identityContinuity: IdentityContinuityStatus,
        trustStateStore: ProtectedTrustStateStore
    ) throws -> OwnerMasterIdentitySetupResult {
        guard identityContinuity == .neverInitialized else {
            throw SetupError.identityContinuityNotEstablished
        }
        guard try !trustStateStore.hasStoredStateMaterial() else {
            throw SetupError.trustStateAlreadyExists
        }
        switch keyStore.lifecycleKeysetStatus() {
        case .absent:
            return try makeResult(keyStore.createInitialMasterKeyset())
        case .complete:
            throw SetupError.identityAlreadyExists
        case .incomplete:
            throw SetupError.identityIncompleteOrRecoveryRequired
        }
    }

    private func makeResult(_ keyset: MasterPublicKeySet) throws -> OwnerMasterIdentitySetupResult {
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
            deviceKeysetDigest: digest
        )
    }
}

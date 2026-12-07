import Foundation

/// Platform-neutral display data for the explicit owner trust-root ceremony.
public struct OwnerFingerprintApprovalRootDetails {
    public let role: String
    public let keyID: String
    public let algorithm: String
    public let candidateRootFingerprint: String
    public let provenance: String
    public let permittedPurpose: String
    public let forbiddenPurposes: String
    public let expiresAtUTC: String

    public init(
        role: String, keyID: String, algorithm: String = "ES256",
        candidateRootFingerprint: String, provenance: String,
        permittedPurpose: String, forbiddenPurposes: String, expiresAtUTC: String
    ) {
        self.role = role
        self.keyID = keyID
        self.algorithm = algorithm
        self.candidateRootFingerprint = candidateRootFingerprint
        self.provenance = provenance
        self.permittedPurpose = permittedPurpose
        self.forbiddenPurposes = forbiddenPurposes
        self.expiresAtUTC = expiresAtUTC
    }
}

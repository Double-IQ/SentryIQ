import CryptoKit
import Foundation

/// Display and signing context derived only from a verified candidate bundle.
public struct OwnerBootstrapApprovalContext {
    public let rootDetails: OwnerFingerprintApprovalPresenter.RootDetails
    public let rootFingerprint: Data
    public let ownerIdentifier: String
    public let canonicalBundle: Data
    public let deviceKeysetDigest: String
    public let bundleFingerprint: String

    public enum ContextError: Error {
        case candidateNotBoundToVerifiedState
        case incompleteTUFMetadata
        case invalidBundle
        case missingOrAmbiguousRoot
        case invalidRootRole
        case invalidMasterKeyset
    }

    /// Enumerate every eligible release root. The consuming app must ask the owner to choose.
    public static func availableReleaseRootKeyIDs(
        in prepared: OwnerBootstrapHTTPClient.PreparedBootstrapState
    ) throws -> [String] {
        let snapshot = prepared.snapshot
        let digest = Data(SHA256.hash(data: snapshot.canonicalBundle))
        let digestHex = digest.map { String(format: "%02x", $0) }.joined()
        guard digestHex == snapshot.bundleSHA256,
              digest == prepared.anchor.bundleSHA256,
              prepared.anchor.ownerID == snapshot.ownerID,
              String(prepared.anchor.sequence) == snapshot.sequence else {
            throw ContextError.candidateNotBoundToVerifiedState
        }
        guard ["root.json", "timestamp.json", "snapshot.json", "targets.json"]
            .allSatisfy({ prepared.verifiedTUFMetadata[$0] != nil }) else {
            throw ContextError.incompleteTUFMetadata
        }
        guard let bundle = try? JSONSerialization.jsonObject(with: snapshot.canonicalBundle) as? [String: Any],
              bundle["owner_id"] as? String == snapshot.ownerID,
              let release = bundle["release_authorisation"] as? [String: Any],
              let keys = release["keys"] as? [[String: Any]],
              let revocations = bundle["revocations"] as? [[String: Any]] else {
            throw ContextError.invalidBundle
        }
        let revokedIDs = Set(revocations.compactMap { $0["kid"] as? String })
        var ids = [String]()
        for key in keys {
            guard let id = key["kid"] as? String,
                  !id.isEmpty,
                  !ids.contains(id),
                  !revokedIDs.contains(id),
                  key["alg"] as? String == "ES256",
                  key["purpose"] as? String == "release-authorisation",
                  let pem = key["public_key_pem"] as? String,
                  (try? P256PublicKeyEncoding.subjectPublicKeyInfoDER(fromPEM: pem)) != nil else {
                throw ContextError.invalidRootRole
            }
            ids.append(id)
        }
        guard !ids.isEmpty else { throw ContextError.missingOrAmbiguousRoot }
        return ids.sorted()
    }

    /// Derive the device-keyset descriptor from a bundle already accepted in protected storage.
    public static func masterKeysetDigest(fromCanonicalBundle canonicalBundle: Data) throws -> String {
        guard let bundle = try? JSONSerialization.jsonObject(with: canonicalBundle) as? [String: Any],
              let master = bundle["master_keyset"] as? [String: Any],
              let signing = master["signing"] as? [String: Any],
              let agreement = master["key_agreement"] as? [String: Any],
              let assurance = master["hardware_assurance"] as? String,
              let signingID = signing["kid"] as? String,
              let signingPEM = signing["public_key_pem"] as? String,
              let agreementID = agreement["kid"] as? String,
              let agreementPEM = agreement["public_key_pem"] as? String,
              signing["alg"] as? String == "ES256",
              agreement["alg"] as? String == "ECDH-ES",
              let signingRaw = try? P256PublicKeyEncoding.rawRepresentation(fromSubjectPublicKeyInfoPEM: signingPEM),
              let agreementRaw = try? P256PublicKeyEncoding.rawRepresentation(fromSubjectPublicKeyInfoPEM: agreementPEM) else {
            throw ContextError.invalidMasterKeyset
        }
        return MasterKeysetDigest.compute(
            signingKeyID: signingID,
            signingPublicKeyRaw: signingRaw,
            agreementKeyID: agreementID,
            agreementPublicKeyRaw: agreementRaw,
            hardwareAssurance: assurance
        )
    }

    public static func fromVerifiedCandidate(
        _ prepared: OwnerBootstrapHTTPClient.PreparedBootstrapState,
        rootKeyID: String
    ) throws -> OwnerBootstrapApprovalContext {
        let snapshot = prepared.snapshot
        guard try availableReleaseRootKeyIDs(in: prepared).contains(rootKeyID) else {
            throw ContextError.invalidRootRole
        }
        let bundleDigest = Data(SHA256.hash(data: snapshot.canonicalBundle))
        let bundleHex = bundleDigest.map { String(format: "%02x", $0) }.joined()
        guard bundleHex == snapshot.bundleSHA256,
              bundleDigest == prepared.anchor.bundleSHA256,
              prepared.anchor.ownerID == snapshot.ownerID,
              String(prepared.anchor.sequence) == snapshot.sequence else {
            throw ContextError.candidateNotBoundToVerifiedState
        }
        guard ["root.json", "timestamp.json", "snapshot.json", "targets.json"]
            .allSatisfy({ prepared.verifiedTUFMetadata[$0] != nil }) else {
            throw ContextError.incompleteTUFMetadata
        }
        guard let bundle = try? JSONSerialization.jsonObject(with: snapshot.canonicalBundle) as? [String: Any],
              bundle["owner_id"] as? String == snapshot.ownerID,
              let release = bundle["release_authorisation"] as? [String: Any],
              let keys = release["keys"] as? [[String: Any]] else {
            throw ContextError.invalidBundle
        }
        let matches = keys.filter { $0["kid"] as? String == rootKeyID }
        guard matches.count == 1, let root = matches.first else {
            throw ContextError.missingOrAmbiguousRoot
        }
        guard root["alg"] as? String == "ES256",
              root["purpose"] as? String == "release-authorisation",
              let rootPEM = root["public_key_pem"] as? String,
              let rootDER = try? P256PublicKeyEncoding.subjectPublicKeyInfoDER(fromPEM: rootPEM) else {
            throw ContextError.invalidRootRole
        }
        let rootFingerprint = Data(SHA256.hash(data: rootDER))
        guard let expiry = bundle["expires_at"] as? String,
              ISO8601DateFormatter().date(from: expiry) != nil else {
            throw ContextError.invalidBundle
        }
        let keysetDigest = try masterKeysetDigest(fromCanonicalBundle: snapshot.canonicalBundle)
        let details = OwnerFingerprintApprovalPresenter.RootDetails(
            role: "release-authorisation",
            keyID: rootKeyID,
            algorithm: "ES256",
            candidateRootFingerprint: rootFingerprint.map { String(format: "%02x", $0) }.joined(),
            provenance: "Selected from the canonical bundle authenticated by the pinned registry anchor and verified TUF metadata",
            permittedPurpose: "release-authorisation",
            forbiddenPurposes: "Any purpose other than release-authorisation",
            expiresAtUTC: "Bundle expiry (no separate key expiry): \(expiry)"
        )
        return OwnerBootstrapApprovalContext(
            rootDetails: details,
            rootFingerprint: rootFingerprint,
            ownerIdentifier: snapshot.ownerID,
            canonicalBundle: snapshot.canonicalBundle,
            deviceKeysetDigest: keysetDigest,
            bundleFingerprint: bundleHex
        )
    }
}

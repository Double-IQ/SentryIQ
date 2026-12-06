import CryptoKit
import Foundation

public enum OwnerIdentityContinuityEnvelopeError: Error {
    case malformedEnvelope
    case unknownSigner
    case invalidSignature
    case invalidPayload
    case wrongOwner
    case staleOrExpired
    case replayedSequence
}

/// A verified, owner-bound continuity response. Callers must persist the highest
/// accepted sequence in protected state and pass it back as minimumSequence.
public struct VerifiedOwnerIdentityContinuityRecord: Decodable {
    public enum State: String, Decodable {
        case uninitialized = "UNINITIALIZED"
        case setupReserved = "SETUP_RESERVED"
        case active = "ACTIVE"
        case recoveryRequired = "RECOVERY_REQUIRED"
    }

    public struct Reservation: Decodable {
        public let id: String
        public let challenge: String
        public let reservedAt: UInt64

        enum CodingKeys: String, CodingKey {
            case id
            case challenge
            case reservedAt = "reserved_at"
        }
    }

    public struct Activation: Decodable {
        public let signingSPKIHash: String
        public let agreementSPKIHash: String
        public let keysetHash: String
        public let assurance: String
        public let receiptID: String
        public let activatedAt: UInt64

        enum CodingKeys: String, CodingKey {
            case signingSPKIHash = "signing_spki_sha256"
            case agreementSPKIHash = "agreement_spki_sha256"
            case keysetHash = "keyset_sha256"
            case assurance
            case receiptID = "receipt_id"
            case activatedAt = "activated_at"
        }
    }

    public let protocolVersion: String
    public let ownerID: String
    public let state: State
    public let sequence: UInt64
    public let issuedAt: UInt64
    public let expiresAt: UInt64
    public let reservation: Reservation?
    public let activation: Activation?

    enum CodingKeys: String, CodingKey {
        case protocolVersion = "protocol"
        case ownerID = "owner_id"
        case state
        case sequence
        case issuedAt = "issued_at"
        case expiresAt = "expires_at"
        case reservation
        case activation
    }
}

public final class OwnerIdentityContinuityEnvelopeVerifier {
    private struct Envelope: Decodable {
        let protocolVersion: String
        let payloadBase64URL: String
        let signerKeyID: String
        let signature: String

        enum CodingKeys: String, CodingKey {
            case protocolVersion = "protocol"
            case payloadBase64URL = "payload_base64url"
            case signerKeyID = "signer_kid"
            case signature
        }
    }

    private let pinnedSignerKeys: [String: String]
    private let decoder = JSONDecoder()
    private static let domain = Data("SENTRYIQ-OWNER-IDENTITY-CONTINUITY-RESPONSE-V1\n".utf8)

    /// Keys are independently provisioned signer key IDs mapped to P-256 SPKI PEM.
    public init(pinnedSignerKeys: [String: String]) {
        self.pinnedSignerKeys = pinnedSignerKeys
    }

    public func verify(
        envelopeData: Data,
        expectedOwnerID: String,
        nowEpochSeconds: UInt64 = UInt64(Date().timeIntervalSince1970),
        minimumSequence: UInt64 = 0
    ) throws -> VerifiedOwnerIdentityContinuityRecord {
        guard let envelope = try? decoder.decode(Envelope.self, from: envelopeData),
              envelope.protocolVersion == "SENTRYIQ-OWNER-IDENTITY-CONTINUITY-ENVELOPE-V1",
              let pem = pinnedSignerKeys[envelope.signerKeyID] else {
            throw OwnerIdentityContinuityEnvelopeError.malformedEnvelope
        }
        guard let payload = Self.decodeBase64URL(envelope.payloadBase64URL),
              let signatureData = Self.decodeBase64URL(envelope.signature),
              signatureData.count == 64 else {
            throw OwnerIdentityContinuityEnvelopeError.malformedEnvelope
        }
        guard let rawKey = try? P256PublicKeyEncoding.rawRepresentation(fromSubjectPublicKeyInfoPEM: pem),
              let key = try? P256.Signing.PublicKey(x963Representation: Data([0x04]) + rawKey),
              let signature = try? P256.Signing.ECDSASignature(rawRepresentation: signatureData) else {
            throw OwnerIdentityContinuityEnvelopeError.unknownSigner
        }

        var transcript = Self.domain
        var length = UInt32(payload.count).bigEndian
        withUnsafeBytes(of: &length) { transcript.append(contentsOf: $0) }
        transcript.append(payload)
        guard key.isValidSignature(signature, for: transcript) else {
            throw OwnerIdentityContinuityEnvelopeError.invalidSignature
        }

        guard let record = try? decoder.decode(VerifiedOwnerIdentityContinuityRecord.self, from: payload),
              record.protocolVersion == "SENTRYIQ-OWNER-IDENTITY-CONTINUITY-V1",
              record.sequence > 0,
              record.ownerID == expectedOwnerID else {
            throw OwnerIdentityContinuityEnvelopeError.wrongOwner
        }
        guard record.issuedAt <= nowEpochSeconds + 5,
              record.expiresAt > nowEpochSeconds,
              record.expiresAt > record.issuedAt,
              record.expiresAt - record.issuedAt <= 60 else {
            throw OwnerIdentityContinuityEnvelopeError.staleOrExpired
        }
        guard record.sequence >= minimumSequence else {
            throw OwnerIdentityContinuityEnvelopeError.replayedSequence
        }
        switch record.state {
        case .uninitialized:
            guard record.sequence == 1, record.reservation == nil, record.activation == nil else {
                throw OwnerIdentityContinuityEnvelopeError.invalidPayload
            }
        case .setupReserved:
            guard record.sequence == 2, Self.validReservation(record.reservation), (record.reservation?.reservedAt ?? 0) > 0, (record.reservation?.reservedAt ?? 0) <= record.issuedAt, record.activation == nil else {
                throw OwnerIdentityContinuityEnvelopeError.invalidPayload
            }
        case .active:
            guard record.sequence == 3, Self.validReservation(record.reservation), (record.reservation?.reservedAt ?? 0) <= record.issuedAt, Self.validActivation(record.activation), let reservation = record.reservation, let activation = record.activation, activation.activatedAt >= reservation.reservedAt, activation.activatedAt <= record.issuedAt else {
                throw OwnerIdentityContinuityEnvelopeError.invalidPayload
            }
        case .recoveryRequired:
            guard record.sequence == 3, Self.validReservation(record.reservation), (record.reservation?.reservedAt ?? 0) <= record.issuedAt, record.activation == nil else {
                throw OwnerIdentityContinuityEnvelopeError.invalidPayload
            }
        }
        return record
    }

    private static func validReservation(_ reservation: VerifiedOwnerIdentityContinuityRecord.Reservation?) -> Bool {
        guard let reservation else { return false }
        return reservation.id.range(of: "^[a-f0-9]{32}$", options: .regularExpression) != nil
            && reservation.challenge.range(of: "^[A-Za-z0-9_-]{43}$", options: .regularExpression) != nil
    }

    private static func validActivation(_ activation: VerifiedOwnerIdentityContinuityRecord.Activation?) -> Bool {
        guard let activation else { return false }
        return [activation.signingSPKIHash, activation.agreementSPKIHash, activation.keysetHash]
            .allSatisfy { $0.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil }
            && activation.receiptID.range(of: "^[a-f0-9]{32}$", options: .regularExpression) != nil
            && ["android-strongbox", "android-tee-qualified", "strongbox", "tee", "secure-enclave", "software", "owner-approved"].contains(activation.assurance)
            && activation.activatedAt > 0
    }

    private static func decodeBase64URL(_ value: String) -> Data? {
        guard value.range(of: "^[A-Za-z0-9_-]+$", options: .regularExpression) != nil else { return nil }
        var base64 = value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        base64 += String(repeating: "=", count: (4 - base64.count % 4) % 4)
        return Data(base64Encoded: base64)
    }
}

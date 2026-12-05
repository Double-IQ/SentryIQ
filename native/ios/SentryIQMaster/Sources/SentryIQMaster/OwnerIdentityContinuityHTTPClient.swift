import CryptoKit
import CoreFoundation
import Foundation

/// Independently provisioned ES256 response signer pin. Never load this from the API.
public struct OwnerContinuitySignerPin {
    public let keyID: String
    public let subjectPublicKeyInfoDER: Data

    public init(keyID: String, subjectPublicKeyInfoDER: Data) {
        self.keyID = keyID
        self.subjectPublicKeyInfoDER = Data(subjectPublicKeyInfoDER)
    }
}

/// Native verifier and transport for the monotonic owner identity-continuity API.
public final class OwnerIdentityContinuityHTTPClient {
    public struct VerifiedStatus {
        public let ownerID: String
        public let state: String
        public let sequence: UInt64
        public let issuedAt: UInt64
        public let expiresAt: UInt64
        public let reservationID: String?
        public let reservationChallenge: Data?

        public var identityContinuity: IdentityContinuityStatus {
            switch state {
            case "UNINITIALIZED": return .neverInitialized
            case "SETUP_RESERVED", "ACTIVE", "RECOVERY_REQUIRED": return .previouslyInitialized
            default: return .unknown
            }
        }
    }

    public struct Reservation {
        public let status: VerifiedStatus
        public let reservationID: String
        public let challenge: Data
    }

    public enum ClientError: Error {
        case invalidOrigin
        case invalidConfiguration
        case invalidResponse
        case httpStatus(Int)
        case unpinnedSigner
        case signatureVerificationFailed
        case ownerBindingMismatch
        case invalidLifetime
        case invalidReservation
        case missingSessionCookie
    }

    private static let domain = Data("SENTRYIQ-OWNER-IDENTITY-CONTINUITY-RESPONSE-V1\n".utf8)
    private let endpoint: URL
    private let session: URLSession
    private let expectedOwnerID: String
    private let signerPins: [String: P256.Signing.PublicKey]
    private let nowEpochSeconds: () -> UInt64

    public init(
        baseURL: URL,
        session: URLSession = .shared,
        expectedOwnerID: String,
        trustedSignerPins: [OwnerContinuitySignerPin],
        nowEpochSeconds: @escaping () -> UInt64 = { UInt64(Date().timeIntervalSince1970) }
    ) throws {
        guard baseURL.scheme?.lowercased() == "https",
              let host = baseURL.host, !host.isEmpty,
              baseURL.user == nil, baseURL.password == nil,
              baseURL.query == nil, baseURL.fragment == nil else {
            throw ClientError.invalidOrigin
        }
        guard !expectedOwnerID.isEmpty, expectedOwnerID.utf8.count <= 256,
              expectedOwnerID.range(of: "^[A-Za-z0-9._:-]+$", options: .regularExpression) != nil,
              !trustedSignerPins.isEmpty else {
            throw ClientError.invalidConfiguration
        }
        var parsed: [String: P256.Signing.PublicKey] = [:]
        for pin in trustedSignerPins {
            guard pin.keyID.range(of: "^[A-Za-z0-9._-]{1,128}$", options: .regularExpression) != nil,
                  parsed[pin.keyID] == nil,
                  Self.isP256SPKI(pin.subjectPublicKeyInfoDER),
                  let key = try? P256.Signing.PublicKey(rawRepresentation: Data(pin.subjectPublicKeyInfoDER.suffix(64))) else {
                throw ClientError.invalidConfiguration
            }
            parsed[pin.keyID] = key
        }
        self.endpoint = baseURL.appendingPathComponent("api/owner-identity-continuity.php")
        self.session = session
        self.expectedOwnerID = expectedOwnerID
        self.signerPins = parsed
        self.nowEpochSeconds = nowEpochSeconds
    }

    public func fetchStatus(completion: @escaping (Result<VerifiedStatus, Error>) -> Void) {
        request(method: "GET", body: nil, csrfToken: nil) { result in
            completion(result.flatMap { object in
                Result { try self.verifyEnvelope(object) }
            })
        }
    }

    public func reserve(csrfToken: String, completion: @escaping (Result<Reservation, Error>) -> Void) {
        request(method: "POST", body: ["action": "reserve"], csrfToken: csrfToken) { result in
            completion(result.flatMap { object in
                Result {
                    let status = try self.verifyEnvelope(object)
                    guard status.state == "SETUP_RESERVED",
                          let id = status.reservationID,
                          let challenge = status.reservationChallenge,
                          challenge.count == 32 else {
                        throw ClientError.invalidReservation
                    }
                    return Reservation(status: status, reservationID: id, challenge: challenge)
                }
            })
        }
    }

    public func activate(
        reservationID: String,
        proof: [String: Any],
        csrfToken: String,
        completion: @escaping (Result<VerifiedStatus, Error>) -> Void
    ) {
        guard reservationID.range(of: "^[a-f0-9]{32}$", options: .regularExpression) != nil else {
            completion(.failure(ClientError.invalidReservation))
            return
        }
        request(
            method: "POST",
            body: ["action": "activate", "reservation_id": reservationID, "proof": proof],
            csrfToken: csrfToken
        ) { result in
            completion(result.flatMap { object in
                Result {
                    let status = try self.verifyEnvelope(object)
                    guard status.state == "ACTIVE", status.reservationID == reservationID else {
                        throw ClientError.invalidReservation
                    }
                    return status
                }
            })
        }
    }

    private func verifyEnvelope(_ envelope: [String: Any]) throws -> VerifiedStatus {
        guard envelope["protocol"] as? String == "SENTRYIQ-OWNER-IDENTITY-CONTINUITY-ENVELOPE-V1",
              let encodedPayload = envelope["payload_base64url"] as? String,
              let payloadBytes = Self.decodeBase64URL(encodedPayload),
              !payloadBytes.isEmpty, payloadBytes.count <= 32_768,
              let signerID = envelope["signer_kid"] as? String,
              let signer = signerPins[signerID],
              let encodedSignature = envelope["signature"] as? String,
              let signatureBytes = Self.decodeBase64URL(encodedSignature),
              signatureBytes.count == 64 else {
            throw ClientError.invalidResponse
        }
        var transcript = Self.domain
        var length = UInt32(payloadBytes.count).bigEndian
        withUnsafeBytes(of: &length) { transcript.append(contentsOf: $0) }
        transcript.append(payloadBytes)
        let signature = try P256.Signing.ECDSASignature(rawRepresentation: signatureBytes)
        guard signer.isValidSignature(signature, for: transcript) else {
            throw ClientError.signatureVerificationFailed
        }

        guard let payload = try JSONSerialization.jsonObject(with: payloadBytes) as? [String: Any],
              payload["protocol"] as? String == "SENTRYIQ-OWNER-IDENTITY-CONTINUITY-V1",
              let ownerID = payload["owner_id"] as? String,
              ownerID == expectedOwnerID,
              let state = payload["state"] as? String,
              ["UNINITIALIZED", "SETUP_RESERVED", "ACTIVE", "RECOVERY_REQUIRED"].contains(state),
              let sequence = Self.uint64(payload["sequence"]),
              let issuedAt = Self.uint64(payload["issued_at"]),
              let expiresAt = Self.uint64(payload["expires_at"]) else {
            throw ClientError.ownerBindingMismatch
        }
        let now = nowEpochSeconds()
        guard issuedAt > 0, expiresAt > issuedAt, expiresAt - issuedAt <= 60,
              issuedAt <= now + 5, now < expiresAt else {
            throw ClientError.invalidLifetime
        }
        var reservationID: String?
        var challenge: Data?
        if let reservation = payload["reservation"] as? [String: Any] {
            if let id = reservation["id"] as? String,
               id.range(of: "^[a-f0-9]{32}$", options: .regularExpression) != nil,
               let encoded = reservation["challenge"] as? String,
               let bytes = Self.decodeBase64URL(encoded), bytes.count == 32 {
                reservationID = id
                challenge = bytes
            }
        }
        if state != "UNINITIALIZED" && (reservationID == nil || challenge == nil) {
            throw ClientError.invalidReservation
        }
        return VerifiedStatus(
            ownerID: ownerID,
            state: state,
            sequence: sequence,
            issuedAt: issuedAt,
            expiresAt: expiresAt,
            reservationID: reservationID,
            reservationChallenge: challenge
        )
    }

    private func request(
        method: String,
        body: [String: Any]?,
        csrfToken: String?,
        completion: @escaping (Result<[String: Any], Error>) -> Void
    ) {
        var request = URLRequest(url: endpoint)
        request.httpMethod = method
        request.cachePolicy = .reloadIgnoringLocalCacheData
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if let body {
            guard let csrfToken, !csrfToken.isEmpty,
                  let bytes = try? JSONSerialization.data(withJSONObject: body) else {
                completion(.failure(ClientError.invalidConfiguration))
                return
            }
            request.httpBody = bytes
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.setValue(csrfToken, forHTTPHeaderField: "X-CSRF-TOKEN")
        }
        session.dataTask(with: request) { data, response, error in
            if let error { completion(.failure(error)); return }
            guard let response = response as? HTTPURLResponse,
                  response.statusCode == 200,
                  response.url?.scheme?.lowercased() == "https",
                  response.url?.host?.lowercased() == self.endpoint.host?.lowercased(),
                  (response.url?.port ?? 443) == (self.endpoint.port ?? 443),
                  response.url?.path == self.endpoint.path,
                  let data, data.count <= 65_536,
                  (response.value(forHTTPHeaderField: "Content-Type") ?? "").lowercased().hasPrefix("application/json"),
                  let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                completion(.failure(ClientError.invalidResponse))
                return
            }
            completion(.success(object))
        }.resume()
    }

    private static func uint64(_ value: Any?) -> UInt64? {
        guard let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID() else { return nil }
        let text = number.stringValue
        guard text.range(of: "^[0-9]{1,20}$", options: .regularExpression) != nil else { return nil }
        return UInt64(text)
    }

    private static func decodeBase64URL(_ value: String) -> Data? {
        guard value.range(of: "^[A-Za-z0-9_-]+$", options: .regularExpression) != nil else { return nil }
        var base64 = value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        base64 += String(repeating: "=", count: (4 - base64.count % 4) % 4)
        guard let decoded = Data(base64Encoded: base64),
              encodeBase64URL(decoded) == value else { return nil }
        return decoded
    }

    private static func encodeBase64URL(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    private static func isP256SPKI(_ der: Data) -> Bool {
        let prefix = Data(hex: "3059301306072a8648ce3d020106082a8648ce3d03010703420004")!
        return der.count == prefix.count + 64 && der.starts(with: prefix)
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

import Foundation

/// Authenticated same-origin transport. Signed envelopes are verified before results leave this client.
public final class OwnerIdentityContinuityHTTPClient {
    public enum ClientError: Error {
        case invalidOrigin
        case invalidResponse
        case httpStatus(Int)
        case transport(Error)
        case untrustedResponse(Error)
    }

    private let endpoint: URL
    private let session: URLSession
    private let verifier: OwnerIdentityContinuityEnvelopeVerifier
    private let expectedOwnerID: String
    private let sequenceStore: OwnerIdentityContinuitySequenceStore?

    public init(
        baseURL: URL,
        expectedOwnerID: String,
        verifier: OwnerIdentityContinuityEnvelopeVerifier,
        sequenceStore: OwnerIdentityContinuitySequenceStore? = nil,
        session: URLSession = .shared
    ) throws {
        guard baseURL.scheme?.lowercased() == "https",
              let host = baseURL.host, !host.isEmpty,
              baseURL.user == nil, baseURL.password == nil,
              baseURL.query == nil, baseURL.fragment == nil,
              !expectedOwnerID.isEmpty else {
            throw ClientError.invalidOrigin
        }
        self.endpoint = baseURL.appendingPathComponent("api/owner-identity-continuity.php")
        self.expectedOwnerID = expectedOwnerID
        self.verifier = verifier
        self.sequenceStore = sequenceStore
        self.session = session
    }

    public func fetchStatus(
        nowEpochSeconds: UInt64 = UInt64(Date().timeIntervalSince1970),
        minimumSequence: UInt64 = 0,
        completion: @escaping (Result<VerifiedOwnerIdentityContinuityRecord, Error>) -> Void
    ) {
        request(body: nil, csrfToken: nil, now: nowEpochSeconds, minimumSequence: minimumSequence, completion: completion)
    }

    public func reserve(
        csrfToken: String,
        nowEpochSeconds: UInt64 = UInt64(Date().timeIntervalSince1970),
        minimumSequence: UInt64 = 0,
        completion: @escaping (Result<VerifiedOwnerIdentityContinuityRecord, Error>) -> Void
    ) {
        request(
            body: ["action": "reserve"],
            csrfToken: csrfToken,
            now: nowEpochSeconds,
            minimumSequence: minimumSequence,
            completion: completion
        )
    }

    public func activate(
        reservationID: String,
        proof: [String: Any],
        csrfToken: String,
        nowEpochSeconds: UInt64 = UInt64(Date().timeIntervalSince1970),
        minimumSequence: UInt64 = 0,
        completion: @escaping (Result<VerifiedOwnerIdentityContinuityRecord, Error>) -> Void
    ) {
        guard reservationID.range(of: "^[a-f0-9]{32}$", options: .regularExpression) != nil else {
            completion(.failure(ClientError.invalidResponse))
            return
        }
        request(
            body: ["action": "activate", "reservation_id": reservationID, "proof": proof],
            csrfToken: csrfToken,
            now: nowEpochSeconds,
            minimumSequence: minimumSequence,
            completion: completion
        )
    }

    private func request(
        body: [String: Any]?,
        csrfToken: String?,
        now: UInt64,
        minimumSequence: UInt64,
        completion: @escaping (Result<VerifiedOwnerIdentityContinuityRecord, Error>) -> Void
    ) {
        var request = URLRequest(url: endpoint)
        request.httpMethod = body == nil ? "GET" : "POST"
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if let body {
            guard let csrfToken, !csrfToken.isEmpty,
                  let encoded = try? JSONSerialization.data(withJSONObject: body) else {
                completion(.failure(ClientError.invalidResponse))
                return
            }
            request.httpBody = encoded
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.setValue(csrfToken, forHTTPHeaderField: "X-CSRF-TOKEN")
        }

        session.dataTask(with: request) { [weak self] data, response, error in
            guard let self else { return }
            if let error {
                completion(.failure(ClientError.transport(error)))
                return
            }
            guard let response = response as? HTTPURLResponse,
                  let responseURL = response.url,
                  responseURL.scheme?.lowercased() == "https",
                  responseURL.host?.lowercased() == self.endpoint.host?.lowercased(),
                  (responseURL.port ?? 443) == (self.endpoint.port ?? 443),
                  responseURL.path == self.endpoint.path,
                  responseURL.query == nil else {
                completion(.failure(ClientError.invalidOrigin))
                return
            }
            guard response.statusCode == 200, let data,
                  response.mimeType?.lowercased() == "application/json",
                  data.count <= 32_768 else {
                completion(.failure(ClientError.httpStatus(response.statusCode)))
                return
            }
            do {
                let durableFloor = try self.sequenceStore?.load() ?? 0
                let record = try self.verifier.verify(
                    envelopeData: data,
                    expectedOwnerID: self.expectedOwnerID,
                    nowEpochSeconds: now,
                    minimumSequence: max(minimumSequence, durableFloor)
                )
                // Commit replay protection only after full envelope verification.
                if record.sequence > durableFloor {
                    try self.sequenceStore?.save(record.sequence)
                }
                completion(.success(record))
            } catch {
                completion(.failure(ClientError.untrustedResponse(error)))
            }
        }.resume()
    }
}

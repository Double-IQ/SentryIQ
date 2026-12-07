import Foundation

/// Minimal seam for testing fail-closed lifecycle mapping without network access.
public protocol OwnerIdentityContinuityStatusFetching {
    func fetchStatus(
        nowEpochSeconds: UInt64,
        minimumSequence: UInt64,
        completion: @escaping (Result<VerifiedOwnerIdentityContinuityRecord, Error>) -> Void
    )
}

extension OwnerIdentityContinuityHTTPClient: OwnerIdentityContinuityStatusFetching {}

/// Maps independently verified server continuity into the owner's first-run gate.
/// Never interprets transport failure, missing local data, or malformed evidence as first-run.
public final class OwnerIdentityContinuityStatusProvider {
    private let client: any OwnerIdentityContinuityStatusFetching

    public init(client: any OwnerIdentityContinuityStatusFetching) {
        self.client = client
    }

    public func fetchStatus(
        nowEpochSeconds: UInt64 = UInt64(Date().timeIntervalSince1970),
        completion: @escaping (IdentityContinuityStatus) -> Void
    ) {
        client.fetchStatus(nowEpochSeconds: nowEpochSeconds, minimumSequence: 0) { result in
            switch result {
            case .success(let record):
                completion(Self.mapVerifiedState(record.state))
            case .failure:
                completion(.unknown)
            }
        }
    }

    /// Pure mapping enables lifecycle-state tests without network or signer configuration.
    public static func mapVerifiedState(
        _ state: VerifiedOwnerIdentityContinuityRecord.State
    ) -> IdentityContinuityStatus {
        switch state {
        case .uninitialized:
            return .neverInitialized
        case .setupReserved, .active, .recoveryRequired:
            return .previouslyInitialized
        }
    }
}

/// Portable lifecycle gate values for native app setup UI.
public enum IdentityContinuityStatus: Equatable {
    case neverInitialized
    case previouslyInitialized
    case unknown
}

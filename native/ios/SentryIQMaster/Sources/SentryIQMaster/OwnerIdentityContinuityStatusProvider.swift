import Foundation

/// Maps independently verified server continuity into the owner's first-run gate.
/// Never interprets transport failure, missing local data, or malformed evidence as first-run.
public final class OwnerIdentityContinuityStatusProvider {
    private let client: OwnerIdentityContinuityHTTPClient

    public init(client: OwnerIdentityContinuityHTTPClient) {
        self.client = client
    }

    public func fetchStatus(
        nowEpochSeconds: UInt64 = UInt64(Date().timeIntervalSince1970),
        completion: @escaping (IdentityContinuityStatus) -> Void
    ) {
        client.fetchStatus(nowEpochSeconds: nowEpochSeconds) { result in
            switch result {
            case .success(let record):
                switch record.state {
                case .uninitialized:
                    completion(.neverInitialized)
                case .setupReserved, .active, .recoveryRequired:
                    completion(.previouslyInitialized)
                }
            case .failure:
                completion(.unknown)
            }
        }
    }
}

/// Portable lifecycle gate values for native app setup UI.
public enum IdentityContinuityStatus {
    case neverInitialized
    case previouslyInitialized
    case unknown
}

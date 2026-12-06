import XCTest
@testable import SentryIQMaster

private struct FailedContinuityStatusClient: OwnerIdentityContinuityStatusFetching {
    func fetchStatus(
        nowEpochSeconds: UInt64,
        minimumSequence: UInt64,
        completion: @escaping (Result<VerifiedOwnerIdentityContinuityRecord, Error>) -> Void
    ) {
        completion(.failure(URLError(.notConnectedToInternet)))
    }
}

final class OwnerIdentityContinuityStatusProviderTests: XCTestCase {
    func testOnlyVerifiedUninitializedStateAllowsFirstRun() {
        XCTAssertEqual(
            OwnerIdentityContinuityStatusProvider.mapVerifiedState(.uninitialized),
            .neverInitialized
        )
        XCTAssertEqual(
            OwnerIdentityContinuityStatusProvider.mapVerifiedState(.setupReserved),
            .previouslyInitialized
        )
        XCTAssertEqual(
            OwnerIdentityContinuityStatusProvider.mapVerifiedState(.active),
            .previouslyInitialized
        )
        XCTAssertEqual(
            OwnerIdentityContinuityStatusProvider.mapVerifiedState(.recoveryRequired),
            .previouslyInitialized
        )
    }

    func testTransportFailureMapsToUnknownAndNeverFirstRun() {
        let provider = OwnerIdentityContinuityStatusProvider(client: FailedContinuityStatusClient())
        let expectation = expectation(description: "fail closed status")
        provider.fetchStatus(nowEpochSeconds: 1) { status in
            XCTAssertEqual(status, .unknown)
            expectation.fulfill()
        }
        wait(for: [expectation], timeout: 1)
    }
}

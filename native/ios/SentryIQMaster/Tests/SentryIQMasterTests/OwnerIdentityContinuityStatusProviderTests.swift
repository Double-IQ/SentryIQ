import XCTest
@testable import SentryIQMaster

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
}

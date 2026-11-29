import XCTest
@testable import SentryIQMaster

final class OwnerMasterIdentitySetupCoordinatorTests: XCTestCase {
    func testUnknownContinuityCannotCreateMasterIdentity() {
        let coordinator = OwnerMasterIdentitySetupCoordinator()
        let store = ProtectedTrustStateStore(
            expectedOwnerID: "owner-1",
            trustedSignerKeys: []
        )
        XCTAssertThrowsError(try coordinator.createAfterExplicitOwnerAction(
            identityContinuity: .unknown,
            trustStateStore: store
        ))
    }

    func testPreviouslyInitializedContinuityCannotRegenerateMasterIdentity() {
        let coordinator = OwnerMasterIdentitySetupCoordinator()
        let store = ProtectedTrustStateStore(
            expectedOwnerID: "owner-1",
            trustedSignerKeys: []
        )
        XCTAssertThrowsError(try coordinator.createAfterExplicitOwnerAction(
            identityContinuity: .previouslyInitialized,
            trustStateStore: store
        ))
    }
}

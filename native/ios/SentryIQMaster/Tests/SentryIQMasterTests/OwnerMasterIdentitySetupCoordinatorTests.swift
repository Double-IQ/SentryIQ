import XCTest
@testable import SentryIQMaster

final class OwnerMasterIdentitySetupCoordinatorTests: XCTestCase {
    func testUnknownContinuityCannotCreateMasterIdentity() {
        let coordinator = OwnerMasterIdentitySetupCoordinator()
        let store = ProtectedTrustStateStore(
            expectedOwnerID: "owner-1",
            trustedSignerKeys: []
        )
        let token = coordinator.issueConfirmationTokenAfterOwnerAction()
        XCTAssertThrowsError(try coordinator.createAfterOwnerConfirmation(
            token: token,
            identityContinuity: .unknown,
            trustStateStore: store
        ))
        XCTAssertThrowsError(try coordinator.createAfterOwnerConfirmation(
            token: token,
            identityContinuity: .neverInitialized,
            trustStateStore: store
        ))
    }

    func testPreviouslyInitializedContinuityCannotRegenerateMasterIdentity() {
        let coordinator = OwnerMasterIdentitySetupCoordinator()
        let store = ProtectedTrustStateStore(
            expectedOwnerID: "owner-1",
            trustedSignerKeys: []
        )
        let token = coordinator.issueConfirmationTokenAfterOwnerAction()
        XCTAssertThrowsError(try coordinator.createAfterOwnerConfirmation(
            token: token,
            identityContinuity: .previouslyInitialized,
            trustStateStore: store
        ))
    }

    func testConfirmationTokenExpiresAndCannotBeReplayed() {
        let coordinator = OwnerMasterIdentitySetupCoordinator()
        let token = coordinator.issueConfirmationToken(nowEpochSeconds: 1_000)
        XCTAssertThrowsError(try coordinator.consumeConfirmationToken(token, nowEpochSeconds: 1_060))
        XCTAssertThrowsError(try coordinator.consumeConfirmationToken(token, nowEpochSeconds: 1_001))
    }

}

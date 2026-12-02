import XCTest
import Security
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
        )) { error in
            guard case OwnerMasterIdentitySetupCoordinator.SetupError.identityContinuityNotEstablished = error else {
                return XCTFail("Expected unknown continuity to block first-run creation, got \(error)")
            }
        }
        let neverInitializedToken = coordinator.issueConfirmationTokenAfterOwnerAction()
        XCTAssertThrowsError(try coordinator.createAfterOwnerConfirmation(
            token: neverInitializedToken,
            identityContinuity: .neverInitialized,
            trustStateStore: store
        )) { error in
            guard case OwnerMasterIdentitySetupCoordinator.SetupError.identityAlreadyExists = error else {
                return XCTFail("Expected the absent Secure Enclave keyset on simulator to be unavailable or existing, got \\(error)")
            }
        }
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
        )) { error in
            guard case OwnerMasterIdentitySetupCoordinator.SetupError.identityContinuityNotEstablished = error else {
                return XCTFail("Expected prior initialization to block regeneration, got \(error)")
            }
        }
    }

    func testConfirmationTokenExpiresAndCannotBeReplayed() {
        let coordinator = OwnerMasterIdentitySetupCoordinator()
        let token = coordinator.issueConfirmationToken(nowEpochSeconds: 1_000)
        XCTAssertThrowsError(try coordinator.consumeConfirmationToken(token, nowEpochSeconds: 1_060))
        XCTAssertThrowsError(try coordinator.consumeConfirmationToken(token, nowEpochSeconds: 1_001))
    }


    func testAbsentProtectedTrustStateDoesNotBlockFirstRunPresenceCheck() throws {
        let service = "co.bichet.sentryiq.tests.identity-setup.\(UUID().uuidString)"
        let store = ProtectedTrustStateStore(
            service: service,
            expectedOwnerID: "owner-1",
            trustedSignerKeys: []
        )
        XCTAssertFalse(try store.hasStoredStateMaterial())
    }

    func testCorruptProtectedTrustStateStillBlocksFirstRun() throws {
        let service = "co.bichet.sentryiq.tests.identity-setup.\(UUID().uuidString)"
        let account = "accepted-trust-bundle-v1"
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        defer { SecItemDelete(query as CFDictionary) }

        var item = query
        item[kSecValueData as String] = Data([0x00, 0xFF, 0x13])
        item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        XCTAssertEqual(SecItemAdd(item as CFDictionary, nil), errSecSuccess)

        let store = ProtectedTrustStateStore(
            service: service,
            expectedOwnerID: "owner-1",
            trustedSignerKeys: []
        )
        XCTAssertTrue(try store.hasStoredStateMaterial())
    }


    func testCorruptTrustStateBlocksIdentityCreationBeforeKeyGeneration() throws {
        let service = "co.bichet.sentryiq.tests.identity-setup.\(UUID().uuidString)"
        let account = "accepted-trust-bundle-v1"
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        defer { SecItemDelete(query as CFDictionary) }

        var item = query
        item[kSecValueData as String] = Data([0x00, 0xFF, 0x13])
        item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        XCTAssertEqual(SecItemAdd(item as CFDictionary, nil), errSecSuccess)

        let store = ProtectedTrustStateStore(
            service: service,
            expectedOwnerID: "owner-1",
            trustedSignerKeys: []
        )
        let coordinator = OwnerMasterIdentitySetupCoordinator()
        let token = coordinator.issueConfirmationTokenAfterOwnerAction()
        XCTAssertThrowsError(try coordinator.createAfterOwnerConfirmation(
            token: token,
            identityContinuity: .neverInitialized,
            trustStateStore: store
        )) { error in
            guard case OwnerMasterIdentitySetupCoordinator.SetupError.trustStateAlreadyExists = error else {
                return XCTFail("Expected existing corrupt trust material to block first-run creation, got \(error)")
            }
        }
    }

}

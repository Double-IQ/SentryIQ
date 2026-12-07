import XCTest
import Security
import CryptoKit
import LocalAuthentication
@testable import SentryIQMaster

final class OwnerMasterIdentitySetupCoordinatorTests: XCTestCase {

    private final class StubMasterIdentityKeyStore: OwnerMasterIdentityKeyStore {
        enum StubError: Error {
            case creationReached
            case loadReached
        }

        var status: MasterKeysetStatus
        private(set) var createCount = 0
        private(set) var loadCount = 0
        private(set) var reservationChallenge: Data?
        var returnsValidKeyset = false

        init(status: MasterKeysetStatus) {
            self.status = status
        }

        func lifecycleKeysetStatus() -> MasterKeysetStatus { status }

        func loadExisting() throws -> MasterPublicKeySet {
            loadCount += 1
            throw StubError.loadReached
        }

        func createInitialMasterKeyset() throws -> MasterPublicKeySet {
            createCount += 1
            if returnsValidKeyset { return Self.validKeyset() }
            throw StubError.creationReached
        }

        private static func validKeyset() -> MasterPublicKeySet {
            let signing = P256.Signing.PrivateKey().publicKey.rawRepresentation
            let agreement = P256.KeyAgreement.PrivateKey().publicKey.rawRepresentation
            return MasterPublicKeySet(
                signing: MasterPublicKeyDescriptor(
                    kid: "test-signing",
                    alg: "ES256",
                    publicKeyPEM: try! P256PublicKeyEncoding.subjectPublicKeyInfoPEM(fromRawRepresentation: signing)
                ),
                keyAgreement: MasterPublicKeyDescriptor(
                    kid: "test-agreement",
                    alg: "ECDH-ES",
                    publicKeyPEM: try! P256PublicKeyEncoding.subjectPublicKeyInfoPEM(fromRawRepresentation: agreement)
                )
            )
        }

        func proveReservationChallenge(_ challenge: Data, keyset: MasterPublicKeySet) throws -> Data {
            reservationChallenge = challenge
            return Data(repeating: 0xA5, count: 64)
        }
    }

    private func emptyTrustStateStore() -> ProtectedTrustStateStore {
        ProtectedTrustStateStore(
            service: "co.bichet.sentryiq.tests.coordinator.\(UUID().uuidString)",
            expectedOwnerID: "owner-1",
            trustedSignerKeys: []
        )
    }

    func testCoordinatorRejectsMalformedReservationChallengeBeforeKeyGeneration() {
        let keyStore = StubMasterIdentityKeyStore(status: .absent)
        let coordinator = OwnerMasterIdentitySetupCoordinator(testKeyStore: keyStore)
        let token = coordinator.issueConfirmationTokenAfterOwnerAction()
        XCTAssertThrowsError(try coordinator.createAfterOwnerConfirmation(
            token: token,
            identityContinuity: .neverInitialized,
            trustStateStore: emptyTrustStateStore(),
            reservationChallenge: Data(repeating: 0x01, count: 31)
        ))
        XCTAssertEqual(keyStore.createCount, 0)
        XCTAssertNil(keyStore.reservationChallenge)
    }

    func testReservationProofUsesExactServerChallengeAfterKeyCreation() throws {
        let keyStore = StubMasterIdentityKeyStore(status: .absent)
        let coordinator = OwnerMasterIdentitySetupCoordinator(testKeyStore: keyStore)
        let challenge = Data((0..<32).map { UInt8($0) })
        let token = coordinator.issueConfirmationTokenAfterOwnerAction()
        keyStore.returnsValidKeyset = true
        let result = try coordinator.createAfterOwnerConfirmation(
            token: token,
            identityContinuity: .neverInitialized,
            trustStateStore: emptyTrustStateStore(),
            reservationChallenge: challenge
        )
        XCTAssertEqual(keyStore.reservationChallenge, challenge)
        XCTAssertEqual(result.reservationProof, Data(repeating: 0xA5, count: 64))
    }

    func testActivationProofCarriesServerVerifierContract() throws {
        let keyStore = StubMasterIdentityKeyStore(status: .absent)
        keyStore.returnsValidKeyset = true
        let coordinator = OwnerMasterIdentitySetupCoordinator(testKeyStore: keyStore)
        let token = coordinator.issueConfirmationTokenAfterOwnerAction()
        let result = try coordinator.createAfterOwnerConfirmation(
            token: token,
            identityContinuity: .neverInitialized,
            trustStateStore: emptyTrustStateStore(),
            reservationChallenge: Data(repeating: 0x21, count: 32)
        )
        let proof = try coordinator.activationProof(for: result)
        XCTAssertEqual(proof["proof_kind"] as? String, "ios-reservation-signature")
        XCTAssertEqual(proof["signing_public_key_pem"] as? String, result.keyset.signing.publicKeyPEM)
        XCTAssertEqual(proof["agreement_public_key_pem"] as? String, result.keyset.keyAgreement.publicKeyPEM)
        XCTAssertEqual((proof["reservation_signature"] as? String)?.count, 86)
        XCTAssertEqual(proof["hardware_assurance"] as? String, "secure-enclave")
        XCTAssertEqual(proof["device_keyset_digest"] as? String, result.deviceKeysetDigest)
    }

    func testSignedActiveReceiptMustMatchBothPublicKeysAndKeysetDigest() throws {
        let keyStore = StubMasterIdentityKeyStore(status: .absent)
        keyStore.returnsValidKeyset = true
        let coordinator = OwnerMasterIdentitySetupCoordinator(testKeyStore: keyStore)
        let token = coordinator.issueConfirmationTokenAfterOwnerAction()
        let result = try coordinator.createAfterOwnerConfirmation(
            token: token,
            identityContinuity: .neverInitialized,
            trustStateStore: emptyTrustStateStore(),
            reservationChallenge: Data(repeating: 0x31, count: 32)
        )
        let payload: [String: Any] = [
            "protocol": "SENTRYIQ-OWNER-IDENTITY-CONTINUITY-V1",
            "owner_id": "owner-1",
            "state": "ACTIVE",
            "sequence": 3,
            "issued_at": 2000,
            "expires_at": 2060,
            "reservation": [
                "id": String(repeating: "a", count: 32),
                "challenge": String(repeating: "A", count: 43),
                "reserved_at": 1900
            ],
            "activation": [
                "signing_spki_sha256": result.signingSPKIFingerprint,
                "agreement_spki_sha256": result.agreementSPKIFingerprint,
                "keyset_sha256": result.deviceKeysetDigest,
                "assurance": "secure-enclave",
                "receipt_id": String(repeating: "b", count: 32),
                "activated_at": 1950
            ]
        ]
        let record = try JSONDecoder().decode(
            VerifiedOwnerIdentityContinuityRecord.self,
            from: JSONSerialization.data(withJSONObject: payload)
        )
        XCTAssertTrue(coordinator.activationReceiptMatches(record, setupResult: result))
        var changed = payload
        var activation = changed["activation"] as! [String: Any]
        activation["assurance"] = "owner-approved"
        changed["activation"] = activation
        let changedRecord = try JSONDecoder().decode(
            VerifiedOwnerIdentityContinuityRecord.self,
            from: JSONSerialization.data(withJSONObject: changed)
        )
        XCTAssertFalse(coordinator.activationReceiptMatches(changedRecord, setupResult: result))
    }

    func testCoordinatorRejectsCompleteIdentityBeforeCallingCreation() {
        let keyStore = StubMasterIdentityKeyStore(status: .complete)
        let coordinator = OwnerMasterIdentitySetupCoordinator(testKeyStore: keyStore)
        let token = coordinator.issueConfirmationTokenAfterOwnerAction()

        XCTAssertThrowsError(try coordinator.createAfterOwnerConfirmation(
            token: token,
            identityContinuity: .neverInitialized,
            trustStateStore: emptyTrustStateStore(),
            reservationChallenge: Data(repeating: 0x01, count: 32)
        )) { error in
            guard case OwnerMasterIdentitySetupCoordinator.SetupError.identityAlreadyExists = error else {
                return XCTFail("Expected complete identity to be rejected before creation, got \(error)")
            }
        }
        XCTAssertEqual(keyStore.createCount, 0)
    }

    func testCoordinatorRejectsIncompleteIdentityBeforeCallingCreation() {
        let keyStore = StubMasterIdentityKeyStore(status: .incomplete)
        let coordinator = OwnerMasterIdentitySetupCoordinator(testKeyStore: keyStore)
        let token = coordinator.issueConfirmationTokenAfterOwnerAction()

        XCTAssertThrowsError(try coordinator.createAfterOwnerConfirmation(
            token: token,
            identityContinuity: .neverInitialized,
            trustStateStore: emptyTrustStateStore(),
            reservationChallenge: Data(repeating: 0x01, count: 32)
        )) { error in
            guard case OwnerMasterIdentitySetupCoordinator.SetupError.identityIncompleteOrRecoveryRequired = error else {
                return XCTFail("Expected incomplete identity to require recovery, got \(error)")
            }
        }
        XCTAssertEqual(keyStore.createCount, 0)
    }

    func testCoordinatorDoesNotCreateWhenProtectedTrustMaterialAlreadyExists() throws {
        let service = "co.bichet.sentryiq.tests.coordinator-trust-state.\(UUID().uuidString)"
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

        let keyStore = StubMasterIdentityKeyStore(status: .absent)
        let coordinator = OwnerMasterIdentitySetupCoordinator(testKeyStore: keyStore)
        let token = coordinator.issueConfirmationTokenAfterOwnerAction()
        let trustStore = ProtectedTrustStateStore(
            service: service,
            expectedOwnerID: "owner-1",
            trustedSignerKeys: []
        )

        XCTAssertThrowsError(try coordinator.createAfterOwnerConfirmation(
            token: token,
            identityContinuity: .neverInitialized,
            trustStateStore: trustStore,
            reservationChallenge: Data(repeating: 0x01, count: 32)
        )) { error in
            guard case OwnerMasterIdentitySetupCoordinator.SetupError.trustStateAlreadyExists = error else {
                return XCTFail("Expected existing protected trust material to block creation, got \(error)")
            }
        }
        XCTAssertEqual(keyStore.createCount, 0)
    }

    func testCoordinatorCallsCreationOnlyAfterAbsentIdentityPassesAllGates() {
        let keyStore = StubMasterIdentityKeyStore(status: .absent)
        let coordinator = OwnerMasterIdentitySetupCoordinator(testKeyStore: keyStore)
        let token = coordinator.issueConfirmationTokenAfterOwnerAction()

        XCTAssertThrowsError(try coordinator.createAfterOwnerConfirmation(
            token: token,
            identityContinuity: .neverInitialized,
            trustStateStore: emptyTrustStateStore(),
            reservationChallenge: Data(repeating: 0x01, count: 32)
        )) { error in
            guard case StubMasterIdentityKeyStore.StubError.creationReached = error else {
                return XCTFail("Expected the isolated key store creation seam to be reached, got \(error)")
            }
        }
        XCTAssertEqual(keyStore.createCount, 1)
    }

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
            trustStateStore: store,
            reservationChallenge: Data(repeating: 0x01, count: 32)
        )) { error in
            guard case OwnerMasterIdentitySetupCoordinator.SetupError.identityContinuityNotEstablished = error else {
                return XCTFail("Expected unknown continuity to block first-run creation, got \(error)")
            }
        }
        XCTAssertNoThrow(try coordinator.validateIdentityContinuity(.neverInitialized))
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
            trustStateStore: store,
            reservationChallenge: Data(repeating: 0x01, count: 32)
        )) { error in
            guard case OwnerMasterIdentitySetupCoordinator.SetupError.identityContinuityNotEstablished = error else {
                return XCTFail("Expected prior initialization to block regeneration, got \(error)")
            }
        }
    }

    func testCompleteMasterIdentityCannotBeTreatedAsFirstRun() {
        let coordinator = OwnerMasterIdentitySetupCoordinator()
        XCTAssertThrowsError(try coordinator.validateKeysetStatusBeforeCreation(.complete)) { error in
            guard case OwnerMasterIdentitySetupCoordinator.SetupError.identityAlreadyExists = error else {
                return XCTFail("Expected a complete identity to block first-run creation, got \(error)")
            }
        }
    }

    func testIncompleteMasterIdentityRequiresRecoveryInsteadOfRegeneration() {
        let coordinator = OwnerMasterIdentitySetupCoordinator()
        XCTAssertThrowsError(try coordinator.validateKeysetStatusBeforeCreation(.incomplete)) { error in
            guard case OwnerMasterIdentitySetupCoordinator.SetupError.identityIncompleteOrRecoveryRequired = error else {
                return XCTFail("Expected an incomplete identity to require recovery, got \(error)")
            }
        }
    }

    func testAbsentMasterIdentityPassesTheLifecycleGate() {
        let coordinator = OwnerMasterIdentitySetupCoordinator()
        XCTAssertNoThrow(try coordinator.validateKeysetStatusBeforeCreation(.absent))
    }

    func testAbandonedConfirmationTokensArePrunedAndBounded() {
        let coordinator = OwnerMasterIdentitySetupCoordinator()
        for second in 1_000..<1_040 {
            _ = coordinator.issueConfirmationToken(nowEpochSeconds: UInt64(second))
        }
        XCTAssertEqual(coordinator.outstandingConfirmationCount, 32)
        _ = coordinator.issueConfirmationToken(nowEpochSeconds: 1_100)
        XCTAssertEqual(coordinator.outstandingConfirmationCount, 1)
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
            trustStateStore: store,
            reservationChallenge: Data(repeating: 0x01, count: 32)
        )) { error in
            guard case OwnerMasterIdentitySetupCoordinator.SetupError.trustStateAlreadyExists = error else {
                return XCTFail("Expected existing corrupt trust material to block first-run creation, got \(error)")
            }
        }
    }

    func testInterruptedSecureEnclaveSetupMarkerRequiresRecovery() throws {
        guard SecureEnclave.isAvailable else {
            throw XCTSkip("Secure Enclave is unavailable on this simulator.")
        }
        let service = "co.bichet.sentryiq.tests.setup-marker.\(UUID().uuidString)"
        let account = "owner-master-keyset-setup-in-progress-v1"
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecUseDataProtectionKeychain as String: true
        ]
        defer { SecItemDelete(query as CFDictionary) }
        var item = query
        item[kSecValueData as String] = Data(UUID().uuidString.utf8)
        item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        item[kSecAttrSynchronizable as String] = false
        let status = SecItemAdd(item as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw XCTSkip("Device Keychain cannot create a passcode-bound test marker (status \(status)).")
        }

        let keyStore = SecureEnclaveMasterKeyStore(keychainService: service)
        XCTAssertEqual(keyStore.lifecycleKeysetStatus(), .incomplete)
        XCTAssertThrowsError(try keyStore.loadExisting()) { error in
            guard case MasterKeyStoreError.incompleteKeyArchive = error else {
                return XCTFail("Expected interrupted setup marker to block loading, got \(error)")
            }
        }
        XCTAssertThrowsError(try keyStore.createInitialMasterKeyset()) { error in
            guard case MasterKeyStoreError.incompleteKeyArchive = error else {
                return XCTFail("Expected interrupted setup marker to block creation/reinitialisation, got \(error)")
            }
        }
        // A rejected retry must not clear the recovery marker.
        XCTAssertEqual(keyStore.lifecycleKeysetStatus(), .incomplete)

        XCTAssertThrowsError(try keyStore.sign(Data("marker-guard".utf8), context: LAContext())) { error in
            guard case MasterKeyStoreError.incompleteKeyArchive = error else {
                return XCTFail("Expected interrupted setup marker to block signing, got \(error)")
            }
        }
        XCTAssertThrowsError(try keyStore.deriveKey(
            peerPublicKeyRaw: Data(),
            salt: Data(),
            sharedInfo: Data(),
            context: LAContext()
        )) { error in
            guard case MasterKeyStoreError.incompleteKeyArchive = error else {
                return XCTFail("Expected interrupted setup marker to block key agreement, got \(error)")
            }
        }
    }


}

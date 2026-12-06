package co.bichet.sentryiq.master

import org.junit.Assert.assertThrows
import org.junit.Test

class OwnerMasterIdentitySetupCoordinatorTest {
    private class FakeKeyStore(var status: MasterKeysetStatus) : OwnerMasterIdentityKeyStore {
        var createCount = 0
        var loadCount = 0
        var attestationChallenge: ByteArray? = null
        override fun lifecycleKeysetStatus() = status
        override fun loadExisting(): AndroidKeystoreMasterKeyStore.PublicKeySet {
            loadCount++
            throw IllegalStateException("load should not be called by first-run creation")
        }
        override fun createInitialMasterKeyset(): AndroidKeystoreMasterKeyStore.PublicKeySet {
            createCount++
            throw IllegalStateException("creation boundary reached")
        }
        override fun createInitialMasterKeyset(challenge: ByteArray?): AndroidKeystoreMasterKeyStore.PublicKeySet {
            attestationChallenge = challenge?.copyOf()
            return createInitialMasterKeyset()
        }
    }

    private fun coordinator() = OwnerMasterIdentitySetupCoordinator(
        AndroidKeystoreMasterKeyStore(teeAttestationPolicy = { _, _, _ -> true })
    )

    @Test fun confirmationTokenIsSingleUse() {
        val coordinator = coordinator()
        val token = coordinator.issueConfirmationToken(nowEpochSeconds = 1_000)
        coordinator.consumeConfirmationToken(token, nowEpochSeconds = 1_001)
        assertThrows(OwnerMasterIdentitySetupCoordinator.SetupException::class.java) {
            coordinator.consumeConfirmationToken(token, nowEpochSeconds = 1_002)
        }
    }

    @Test fun abandonedTokensArePrunedAndOutstandingTokensAreBounded() {
        val coordinator = coordinator()
        repeat(40) { index -> coordinator.issueConfirmationToken(nowEpochSeconds = 1_000L + index) }
        org.junit.Assert.assertEquals(32, coordinator.outstandingConfirmationCount)
        coordinator.issueConfirmationToken(nowEpochSeconds = 1_100L)
        org.junit.Assert.assertEquals(1, coordinator.outstandingConfirmationCount)
    }

    @Test fun confirmationTokenExpiresAtSixtySeconds() {
        val coordinator = coordinator()
        val token = coordinator.issueConfirmationToken(nowEpochSeconds = 1_000)
        assertThrows(OwnerMasterIdentitySetupCoordinator.SetupException::class.java) {
            coordinator.consumeConfirmationToken(token, nowEpochSeconds = 1_060)
        }
    }

    @Test fun confirmationTokenCannotBeReboundToAnotherIntentOrExpiry() {
        val coordinator = coordinator()
        val token = coordinator.issueConfirmationToken(nowEpochSeconds = 1_000)
        val altered = token.copy(intent = "SENTRYIQ-OTHER-INTENT")
        assertThrows(OwnerMasterIdentitySetupCoordinator.SetupException::class.java) {
            coordinator.consumeConfirmationToken(altered, nowEpochSeconds = 1_001)
        }
        assertThrows(OwnerMasterIdentitySetupCoordinator.SetupException::class.java) {
            coordinator.consumeConfirmationToken(token, nowEpochSeconds = 1_002)
        }
    }
    @Test fun absentKeysetPassesFirstRunCreationGate() {
        coordinator().validateKeysetStatusBeforeCreation(MasterKeysetStatus.ABSENT)
    }

    @Test fun completeKeysetIsRejectedByFirstRunCreationGate() {
        val error = assertThrows(OwnerMasterIdentitySetupCoordinator.SetupException::class.java) {
            coordinator().validateKeysetStatusBeforeCreation(MasterKeysetStatus.COMPLETE)
        }
        org.junit.Assert.assertTrue(error.message!!.contains("already exists"))
    }

    @Test fun incompleteKeysetRequiresRecoveryAndIsRejectedByFirstRunGate() {
        val error = assertThrows(OwnerMasterIdentitySetupCoordinator.SetupException::class.java) {
            coordinator().validateKeysetStatusBeforeCreation(MasterKeysetStatus.INCOMPLETE)
        }
        org.junit.Assert.assertTrue(error.message!!.contains("recovery"))
    }

    @Test fun onlyNeverInitializedContinuityPassesFirstRunGate() {
        val coordinator = coordinator()
        coordinator.validateIdentityContinuity(IdentityContinuityStatus.NEVER_INITIALIZED)
        assertThrows(OwnerMasterIdentitySetupCoordinator.SetupException::class.java) {
            coordinator.validateIdentityContinuity(IdentityContinuityStatus.UNKNOWN)
        }
        assertThrows(OwnerMasterIdentitySetupCoordinator.SetupException::class.java) {
            coordinator.validateIdentityContinuity(IdentityContinuityStatus.PREVIOUSLY_INITIALIZED)
        }
    }

    @Test fun coordinatorRejectsCompleteKeysetBeforeCreation() {
        val store = FakeKeyStore(MasterKeysetStatus.COMPLETE)
        val coordinator = OwnerMasterIdentitySetupCoordinator(store, Unit)
        val token = coordinator.issueConfirmationTokenAfterOwnerAction()
        assertThrows(OwnerMasterIdentitySetupCoordinator.SetupException::class.java) {
            coordinator.createAfterOwnerConfirmation(token, IdentityContinuityStatus.NEVER_INITIALIZED, ByteArray(32)) { false }
        }
        org.junit.Assert.assertEquals(0, store.createCount)
    }

    @Test fun coordinatorRejectsIncompleteKeysetBeforeCreation() {
        val store = FakeKeyStore(MasterKeysetStatus.INCOMPLETE)
        val coordinator = OwnerMasterIdentitySetupCoordinator(store, Unit)
        val token = coordinator.issueConfirmationTokenAfterOwnerAction()
        assertThrows(OwnerMasterIdentitySetupCoordinator.SetupException::class.java) {
            coordinator.createAfterOwnerConfirmation(token, IdentityContinuityStatus.NEVER_INITIALIZED, ByteArray(32)) { false }
        }
        org.junit.Assert.assertEquals(0, store.createCount)
    }

    @Test fun coordinatorRejectsUnknownContinuityBeforeTrustOrKeyStoreAccess() {
        val store = FakeKeyStore(MasterKeysetStatus.ABSENT)
        val coordinator = OwnerMasterIdentitySetupCoordinator(store, Unit)
        val token = coordinator.issueConfirmationTokenAfterOwnerAction()
        assertThrows(OwnerMasterIdentitySetupCoordinator.SetupException::class.java) {
            coordinator.createAfterOwnerConfirmation(token, IdentityContinuityStatus.UNKNOWN, ByteArray(32)) {
                throw AssertionError("trust state must not be queried when continuity is unknown")
            }
        }
        org.junit.Assert.assertEquals(0, store.createCount)
    }

    @Test fun coordinatorRejectsExistingTrustMaterialBeforeKeyGeneration() {
        val store = FakeKeyStore(MasterKeysetStatus.ABSENT)
        val coordinator = OwnerMasterIdentitySetupCoordinator(store, Unit)
        val token = coordinator.issueConfirmationTokenAfterOwnerAction()
        assertThrows(OwnerMasterIdentitySetupCoordinator.SetupException::class.java) {
            coordinator.createAfterOwnerConfirmation(token, IdentityContinuityStatus.NEVER_INITIALIZED, ByteArray(32)) { true }
        }
        org.junit.Assert.assertEquals(0, store.createCount)
    }

    @Test fun reservationChallengeIsPassedUnchangedToTheKeyStore() {
        val store = FakeKeyStore(MasterKeysetStatus.ABSENT)
        val coordinator = OwnerMasterIdentitySetupCoordinator(store, Unit)
        val token = coordinator.issueConfirmationTokenAfterOwnerAction()
        val challenge = ByteArray(32) { it.toByte() }
        assertThrows(IllegalStateException::class.java) {
            coordinator.createAfterOwnerConfirmation(
                token,
                IdentityContinuityStatus.NEVER_INITIALIZED,
                challenge
            ) { false }
        }
        org.junit.Assert.assertArrayEquals(challenge, store.attestationChallenge)
        org.junit.Assert.assertEquals(1, store.createCount)
    }

    @Test fun malformedReservationChallengeIsRejectedBeforeKeyGeneration() {
        val store = FakeKeyStore(MasterKeysetStatus.ABSENT)
        val coordinator = OwnerMasterIdentitySetupCoordinator(store, Unit)
        val token = coordinator.issueConfirmationTokenAfterOwnerAction()
        assertThrows(OwnerMasterIdentitySetupCoordinator.SetupException::class.java) {
            coordinator.createAfterOwnerConfirmation(
                token,
                IdentityContinuityStatus.NEVER_INITIALIZED,
                ByteArray(31)
            ) { false }
        }
        org.junit.Assert.assertEquals(0, store.createCount)
    }

    @Test fun coordinatorReachesCreationOnlyAfterAllFirstRunGatesPass() {
        val store = FakeKeyStore(MasterKeysetStatus.ABSENT)
        val coordinator = OwnerMasterIdentitySetupCoordinator(store, Unit)
        val token = coordinator.issueConfirmationTokenAfterOwnerAction()
        assertThrows(IllegalStateException::class.java) {
            coordinator.createAfterOwnerConfirmation(token, IdentityContinuityStatus.NEVER_INITIALIZED, ByteArray(32)) { false }
        }
        org.junit.Assert.assertEquals(1, store.createCount)
        org.junit.Assert.assertEquals(0, store.loadCount)
    }

}

package co.bichet.sentryiq.master

import org.junit.Assert.assertThrows
import org.junit.Test

class OwnerMasterIdentitySetupCoordinatorTest {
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

}

package co.bichet.sentryiq.master

import org.junit.Assert.assertEquals
import org.junit.Test

class OwnerIdentityContinuityStatusProviderTest {
    @Test
    fun onlySignedUninitializedStateAuthorizesFirstRun() {
        assertEquals(
            IdentityContinuityStatus.NEVER_INITIALIZED,
            OwnerIdentityContinuityStatusProvider.mapVerifiedState(
                OwnerIdentityContinuityEnvelopeVerifier.State.UNINITIALIZED
            )
        )
        listOf(
            OwnerIdentityContinuityEnvelopeVerifier.State.SETUP_RESERVED,
            OwnerIdentityContinuityEnvelopeVerifier.State.ACTIVE,
            OwnerIdentityContinuityEnvelopeVerifier.State.RECOVERY_REQUIRED
        ).forEach { state ->
            assertEquals(
                IdentityContinuityStatus.PREVIOUSLY_INITIALIZED,
                OwnerIdentityContinuityStatusProvider.mapVerifiedState(state)
            )
        }
    }

    @Test
    fun verificationOrTransportFailureMapsToUnknown() {
        val provider = OwnerIdentityContinuityStatusProvider.forTesting {
            throw OwnerIdentityContinuityEnvelopeVerifier.VerificationException("untrusted evidence")
        }
        assertEquals(IdentityContinuityStatus.UNKNOWN, provider.fetchStatus(10))
    }
}

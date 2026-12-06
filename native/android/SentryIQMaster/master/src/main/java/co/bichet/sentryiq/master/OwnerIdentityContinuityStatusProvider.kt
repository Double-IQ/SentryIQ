package co.bichet.sentryiq.master

/**
 * Converts signed server continuity evidence into the narrow first-run gate
 * consumed by the existing setup coordinator. Transport, signature, owner,
 * freshness, and durable sequence validation are delegated to the configured
 * continuity client; any failure maps to UNKNOWN (fail closed).
 */
class OwnerIdentityContinuityStatusProvider private constructor(
    private val fetchVerifiedRecord: (Long) -> OwnerIdentityContinuityEnvelopeVerifier.VerifiedRecord
) {
    constructor(client: OwnerIdentityContinuityHttpClient) : this({ now -> client.fetchStatus(now) })

    fun fetchStatus(nowEpochSeconds: Long = System.currentTimeMillis() / 1000L): IdentityContinuityStatus =
        try {
            mapVerifiedState(fetchVerifiedRecord(nowEpochSeconds).state)
        } catch (_: Exception) {
            IdentityContinuityStatus.UNKNOWN
        }

    companion object {
        /** Pure mapping kept separately so every lifecycle state has a regression test. */
        fun mapVerifiedState(state: OwnerIdentityContinuityEnvelopeVerifier.State): IdentityContinuityStatus =
            when (state) {
                OwnerIdentityContinuityEnvelopeVerifier.State.UNINITIALIZED ->
                    IdentityContinuityStatus.NEVER_INITIALIZED
                OwnerIdentityContinuityEnvelopeVerifier.State.SETUP_RESERVED,
                OwnerIdentityContinuityEnvelopeVerifier.State.ACTIVE,
                OwnerIdentityContinuityEnvelopeVerifier.State.RECOVERY_REQUIRED ->
                    IdentityContinuityStatus.PREVIOUSLY_INITIALIZED
            }

        internal fun forTesting(fetcher: (Long) -> OwnerIdentityContinuityEnvelopeVerifier.VerifiedRecord) =
            OwnerIdentityContinuityStatusProvider(fetcher)
    }
}

package co.bichet.sentryiq.master

import java.security.MessageDigest

/**
 * Coordinates the native first-run bootstrap sequence.
 *
 * Trust is not persisted until the server accepts the one-use owner signature.
 * The caller must construct ProtectedTrustStateStore with the independently
 * provisioned owner ID and registry signer pin. No API-delivered value is used
 * to create those pins.
 *
 * Fingerprint comparison and per-use hardware signing remain the responsibility
 * of OwnerFingerprintApprovalPrompt/OwnerFingerprintApprovalCeremony. This
 * class only accepts their completed proof and binds it to this exact pending
 * bootstrap transaction.
 */
class OwnerBootstrapOrchestrator(
    private val client: OwnerBootstrapHttpClient,
    private val trustStore: ProtectedTrustStateStore
) {
    sealed class StartResult {
        data class AlreadyTrusted(
            val state: OwnerBootstrapHttpClient.VerifiedBootstrapState
        ) : StartResult()

        data class AwaitingOwnerApproval(
            val prepared: OwnerBootstrapHttpClient.PreparedBootstrapState,
            val challenge: OwnerBootstrapHttpClient.Challenge
        ) : StartResult()
    }

    class OrchestrationException(message: String) : Exception(message)

    /**
     * Fetches the snapshot, validates the separately pinned registry anchor,
     * validates the TUF refresh chain, then issues a one-use owner challenge.
     */
    fun begin(): StartResult {
        return when (val result = client.fetchAndVerifyTUFState(trustStore)) {
            is OwnerBootstrapHttpClient.BootstrapResult.AlreadyAccepted ->
                StartResult.AlreadyTrusted(result.verified)

            is OwnerBootstrapHttpClient.BootstrapResult.ApprovalRequired -> {
                val challenge = client.issueChallenge(result.prepared.snapshot.csrfToken)
                requireChallengeBinding(result.prepared.snapshot, challenge)
                StartResult.AwaitingOwnerApproval(result.prepared, challenge)
            }
        }
    }

    /**
     * Completes only the challenge returned by begin(). The HTTP client verifies
     * the proof/challenge transcript binding, accepts the proof server-side, and
     * persists the verified bundle/TUF bytes only after a valid receipt returns.
     */
    fun complete(
        pending: StartResult.AwaitingOwnerApproval,
        proof: OwnerFingerprintApprovalCeremony.ApprovalProof
    ): OwnerBootstrapHttpClient.VerifiedBootstrapState {
        requireChallengeBinding(pending.prepared.snapshot, pending.challenge)
        requireProofBinding(pending.challenge, proof)
        val (_, verified) = client.submitApprovalAndPersist(
            proof,
            pending.challenge,
            pending.prepared.snapshot.csrfToken,
            pending.prepared,
            trustStore
        )
        return verified
    }

    companion object {
        internal fun requireProofBinding(
            challenge: OwnerBootstrapHttpClient.Challenge,
            proof: OwnerFingerprintApprovalCeremony.ApprovalProof
        ) {
            if (!MessageDigest.isEqual(proof.challenge, challenge.bytes) ||
                proof.bundleFingerprint != challenge.bundleSha256 ||
                proof.purpose != challenge.purpose ||
                proof.expiresAt.toLong() != challenge.expiresAt) {
                throw OrchestrationException("Owner proof does not belong to this pending bootstrap challenge.")
            }
        }
        internal fun requireChallengeBinding(
            snapshot: OwnerBootstrapHttpClient.Snapshot,
            challenge: OwnerBootstrapHttpClient.Challenge,
            nowEpochSeconds: Long = System.currentTimeMillis() / 1000L
        ) {
            if (!snapshot.bundleSha256.matches(Regex("^[a-f0-9]{64}$")) ||
                challenge.bundleSha256 != snapshot.bundleSha256 ||
                challenge.purpose != "bootstrap-release-root" ||
                challenge.bytes.size != 32 ||
                challenge.value.length != 43 ||
                !MessageDigest.isEqual(
                    challenge.bytes,
                    decodeBase64Url(challenge.value)
                ) ||
                challenge.expiresAt <= nowEpochSeconds ||
                challenge.expiresAt - nowEpochSeconds > 300L) {
                throw OrchestrationException("Server challenge is not bound to the verified bundle or has an invalid lifetime.")
            }
        }

        private fun decodeBase64Url(value: String): ByteArray =
            try {
                java.util.Base64.getUrlDecoder().decode(value)
            } catch (error: IllegalArgumentException) {
                throw OrchestrationException("Server challenge encoding is invalid.")
            }
    }
}

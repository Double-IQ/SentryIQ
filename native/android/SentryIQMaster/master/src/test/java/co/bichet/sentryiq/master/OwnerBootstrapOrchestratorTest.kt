package co.bichet.sentryiq.master

import org.junit.Assert.assertThrows
import org.junit.Test
import java.util.Base64

class OwnerBootstrapOrchestratorTest {
    private val now = 1_800_000_000L
    private val digest = "a".repeat(64)
    private val challengeBytes = ByteArray(32) { it.toByte() }
    private val challengeValue = Base64.getUrlEncoder().withoutPadding().encodeToString(challengeBytes)

    private fun snapshot(bundleDigest: String = digest) =
        OwnerBootstrapHttpClient.Snapshot(
            ownerId = "owner-1",
            sequence = "1",
            bundleSha256 = bundleDigest,
            canonicalBundle = byteArrayOf(1, 2, 3),
            registryAnchorPayload = byteArrayOf(4),
            registryAnchorSignature = ByteArray(64),
            tufMetadata = mapOf("root.json" to byteArrayOf(1)),
            csrfToken = "csrf"
        )

    private fun challenge(
        bundleDigest: String = digest,
        purpose: String = "bootstrap-release-root",
        bytes: ByteArray = challengeBytes,
        value: String = challengeValue,
        expiry: Long = now + 300
    ) = OwnerBootstrapHttpClient.Challenge(value, bytes, purpose, bundleDigest, expiry)

    @Test fun acceptsChallengeBoundToExactBundleAndWithinFiveMinuteWindow() {
        OwnerBootstrapOrchestrator.requireChallengeBinding(snapshot(), challenge(), now)
    }

    @Test fun rejectsChallengeForDifferentBundle() {
        assertThrows(OwnerBootstrapOrchestrator.OrchestrationException::class.java) {
            OwnerBootstrapOrchestrator.requireChallengeBinding(snapshot(), challenge(bundleDigest = "b".repeat(64)), now)
        }
    }

    @Test fun rejectsWrongPurpose() {
        assertThrows(OwnerBootstrapOrchestrator.OrchestrationException::class.java) {
            OwnerBootstrapOrchestrator.requireChallengeBinding(snapshot(), challenge(purpose = "other"), now)
        }
    }

    @Test fun rejectsExpiredChallenge() {
        assertThrows(OwnerBootstrapOrchestrator.OrchestrationException::class.java) {
            OwnerBootstrapOrchestrator.requireChallengeBinding(snapshot(), challenge(expiry = now), now)
        }
    }

    @Test fun rejectsChallengeLifetimeLongerThanFiveMinutes() {
        assertThrows(OwnerBootstrapOrchestrator.OrchestrationException::class.java) {
            OwnerBootstrapOrchestrator.requireChallengeBinding(snapshot(), challenge(expiry = now + 301), now)
        }
    }

    @Test fun rejectsChallengeBytesThatDoNotMatchEncodedValue() {
        assertThrows(OwnerBootstrapOrchestrator.OrchestrationException::class.java) {
            OwnerBootstrapOrchestrator.requireChallengeBinding(
                snapshot(),
                challenge(bytes = ByteArray(32) { 0x7f }),
                now
            )
        }
    }

    @Test fun rejectsMalformedBundleDigest() {
        assertThrows(OwnerBootstrapOrchestrator.OrchestrationException::class.java) {
            OwnerBootstrapOrchestrator.requireChallengeBinding(snapshot(bundleDigest = "not-a-digest"), challenge(), now)
        }
    }
    private fun proof(
        bundleFingerprint: String = digest,
        purpose: String = "bootstrap-release-root",
        challenge: ByteArray = challengeBytes,
        expiresAt: Long = now + 300
    ) = OwnerFingerprintApprovalCeremony.ApprovalProof(
        bundleFingerprint = bundleFingerprint,
        rootRole = "release-authorisation",
        rootKeyId = "release-root-1",
        rootFingerprint = "b".repeat(64),
        deviceKeysetDigest = "c".repeat(64),
        purpose = purpose,
        challenge = challenge,
        expiresAt = expiresAt,
        signature = byteArrayOf(1)
    )

    @Test fun acceptsProofBoundToExactIssuedChallenge() {
        OwnerBootstrapOrchestrator.requireProofBinding(challenge(), proof())
    }

    @Test fun rejectsProofBoundToDifferentChallengeBytes() {
        org.junit.Assert.assertThrows(OwnerBootstrapOrchestrator.OrchestrationException::class.java) {
            OwnerBootstrapOrchestrator.requireProofBinding(
                challenge(),
                proof(challenge = ByteArray(32) { 0x7f })
            )
        }
    }

    @Test fun rejectsProofForDifferentBundlePurposeOrExpiry() {
        org.junit.Assert.assertThrows(OwnerBootstrapOrchestrator.OrchestrationException::class.java) {
            OwnerBootstrapOrchestrator.requireProofBinding(challenge(), proof(bundleFingerprint = "d".repeat(64)))
        }
        org.junit.Assert.assertThrows(OwnerBootstrapOrchestrator.OrchestrationException::class.java) {
            OwnerBootstrapOrchestrator.requireProofBinding(challenge(), proof(purpose = "other"))
        }
        org.junit.Assert.assertThrows(OwnerBootstrapOrchestrator.OrchestrationException::class.java) {
            OwnerBootstrapOrchestrator.requireProofBinding(challenge(), proof(expiresAt = now + 299))
        }
    }

}

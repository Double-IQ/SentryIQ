package co.bichet.sentryiq.master

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.spec.ECGenParameterSpec
import java.util.Base64

@RunWith(AndroidJUnit4::class)
class OwnerBootstrapApprovalContextTest {
    private fun pem(): String {
        val generator = KeyPairGenerator.getInstance("EC")
        generator.initialize(ECGenParameterSpec("secp256r1"))
        val der = generator.generateKeyPair().public.encoded
        return "-----BEGIN PUBLIC KEY-----\n" +
            Base64.getMimeEncoder(64, byteArrayOf(10)).encodeToString(der) +
            "\n-----END PUBLIC KEY-----"
    }

    private fun prepared(
        rootPurpose: String = "release-authorisation",
        duplicateRoot: Boolean = false,
        multipleRoots: Boolean = false,
        revokeRoot: Boolean = false,
        ownerId: String = "owner-1",
        bundleOwnerId: String = ownerId,
        tamperDigest: Boolean = false
    ): OwnerBootstrapHttpClient.PreparedBootstrapState {
        val rootPem = pem()
        val root = JSONObject()
            .put("kid", "release-root-1")
            .put("alg", "ES256")
            .put("public_key_pem", rootPem)
            .put("purpose", rootPurpose)
        val roots = JSONArray().put(root)
        if (duplicateRoot) roots.put(JSONObject(root.toString()))
        if (multipleRoots) roots.put(
            JSONObject()
                .put("kid", "release-root-2")
                .put("alg", "ES256")
                .put("public_key_pem", pem())
                .put("purpose", "release-authorisation")
        )
        val bundle = JSONObject()
            .put("type", "SENTRYIQ-TRUST-BUNDLE")
            .put("owner_id", bundleOwnerId)
            .put("expires_at", "2026-12-01T00:00:00Z")
            .put("master_keyset", JSONObject()
                .put("hardware_assurance", "android-strongbox")
                .put("signing", JSONObject().put("kid", "master-sign-1").put("alg", "ES256").put("public_key_pem", pem()))
                .put("key_agreement", JSONObject().put("kid", "master-agree-1").put("alg", "ECDH-ES").put("public_key_pem", pem())))
            .put("release_authorisation", JSONObject().put("keys", roots))
            .put("revocations", if (revokeRoot) JSONArray().put(
                JSONObject().put("kid", "release-root-1")
                    .put("effective_at", "2026-11-01T00:00:00Z")
                    .put("reason", "test revocation")
            ) else JSONArray())
        val bytes = bundle.toString().toByteArray(Charsets.UTF_8)
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        val digestHex = digest.joinToString("") { "%02x".format(it.toInt() and 0xff) }
        val anchor = ProtectedTrustStateStore.RegistryAnchor(
            sequence = 1uL,
            bundleSha256 = digest,
            signedPayload = byteArrayOf(1),
            signature = ByteArray(64),
            issuedAt = 1_800_000_000,
            expiresAt = 1_800_086_400,
            previousBundleSha256 = null,
            ownerId = ownerId,
            signerKeyId = "registry-root-1"
        )
        val snapshot = OwnerBootstrapHttpClient.Snapshot(
            ownerId = ownerId,
            sequence = "1",
            bundleSha256 = if (tamperDigest) "0".repeat(64) else digestHex,
            canonicalBundle = bytes,
            registryAnchorPayload = byteArrayOf(1),
            registryAnchorSignature = ByteArray(64),
            tufMetadata = emptyMap(),
            csrfToken = "csrf"
        )
        return OwnerBootstrapHttpClient.PreparedBootstrapState(
            snapshot,
            anchor,
            null,
            mapOf(
                "root.json" to byteArrayOf(1),
                "timestamp.json" to byteArrayOf(1),
                "snapshot.json" to byteArrayOf(1),
                "targets.json" to byteArrayOf(1)
            )
        )
    }

    @Test fun derivesFingerprintsAndRoleBoundDisplayDetailsFromVerifiedBundle() {
        val context = OwnerBootstrapApprovalContext.fromVerifiedCandidate(
            prepared(),
            "release-root-1"
        )
        assertEquals("owner-1", context.ownerIdentifier)
        assertEquals("release-authorisation", context.rootDetails.role)
        assertEquals("release-authorisation", context.rootDetails.permittedPurpose)
        assertEquals("Any purpose other than release-authorisation", context.rootDetails.forbiddenPurposes)
        assertEquals(64, context.rootDetails.fingerprintSha256.length)
        assertEquals(64, context.bundleFingerprint.length)
        assertEquals(64, context.deviceKeysetDigest.length)
    }

    @Test fun rejectsWrongRootPurpose() {
        assertThrows(IllegalArgumentException::class.java) {
            OwnerBootstrapApprovalContext.fromVerifiedCandidate(
                prepared(rootPurpose = "verifier-report"),
                "release-root-1"
            )
        }
    }

    @Test fun rejectsAmbiguousRootId() {
        assertThrows(IllegalArgumentException::class.java) {
            OwnerBootstrapApprovalContext.fromVerifiedCandidate(
                prepared(duplicateRoot = true),
                "release-root-1"
            )
        }
    }

    @Test fun rejectsOwnerOrBundleDigestSubstitution() {
        assertThrows(IllegalArgumentException::class.java) {
            OwnerBootstrapApprovalContext.fromVerifiedCandidate(
                prepared(bundleOwnerId = "other-owner"),
                "release-root-1"
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            OwnerBootstrapApprovalContext.fromVerifiedCandidate(
                prepared(tamperDigest = true),
                "release-root-1"
            )
        }
    }
    @Test fun enumeratesAllEligibleRootsForExplicitOwnerSelection() {
        val ids = OwnerBootstrapApprovalContext.availableReleaseRootKeyIds(
            prepared(multipleRoots = true)
        )
        assertEquals(listOf("release-root-1", "release-root-2"), ids)
    }

    @Test fun derivesSameMasterKeysetDigestForPendingAndAcceptedBundles() {
        val candidate = prepared()
        val context = OwnerBootstrapApprovalContext.fromVerifiedCandidate(candidate, "release-root-1")
        assertEquals(
            context.deviceKeysetDigest,
            OwnerBootstrapApprovalContext.masterKeysetDigestFromCanonicalBundle(candidate.snapshot.canonicalBundle)
        )
    }

    @Test fun rejectsRevokedReleaseRoot() {
        assertThrows(IllegalArgumentException::class.java) {
            OwnerBootstrapApprovalContext.availableReleaseRootKeyIds(prepared(revokeRoot = true))
        }
    }

}

package co.bichet.sentryiq.master

import org.json.JSONObject
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.interfaces.ECPublicKey
import java.security.spec.X509EncodedKeySpec
import java.time.Instant
import java.util.Base64

/**
 * Approval display context extracted only from a registry-anchor/TUF-verified
 * candidate. It deliberately does not accept display labels from HTTP fields.
 */
data class OwnerBootstrapApprovalContext(
    val rootDetails: OwnerFingerprintApprovalPrompt.RootDetails,
    val rootFingerprint: ByteArray,
    val ownerIdentifier: String,
    val canonicalBundle: ByteArray,
    val deviceKeysetDigest: String,
    val bundleFingerprint: String
) {
    companion object {
        private val P256_SPKI_PREFIX = hex(
            "3059301306072a8648ce3d020106082a8648ce3d03010703420004"
        )

        /** Enumerate every eligible release root; callers must present the choice to the owner. */
        fun availableReleaseRootKeyIds(
            prepared: OwnerBootstrapHttpClient.PreparedBootstrapState
        ): List<String> {
            val snapshot = prepared.snapshot
            val digest = sha256(snapshot.canonicalBundle)
            require(hex(digest) == snapshot.bundleSha256 &&
                MessageDigest.isEqual(digest, prepared.anchor.bundleSha256) &&
                prepared.anchor.ownerId == snapshot.ownerId &&
                prepared.anchor.sequence.toString() == snapshot.sequence) {
                "Candidate bundle is not bound to the verified registry anchor."
            }
            require(listOf("root.json", "timestamp.json", "snapshot.json", "targets.json")
                .all { it in prepared.verifiedTufMetadata })
            val bundle = JSONObject(snapshot.canonicalBundle.toString(Charsets.UTF_8))
            require(bundle.optString("owner_id") == snapshot.ownerId)
            val revocations = bundle.optJSONArray("revocations")
                ?: throw IllegalArgumentException("Trust bundle revocations are missing.")
            val revokedIds = (0 until revocations.length()).map { revocations.getJSONObject(it).getString("kid") }.toSet()
            val keys = bundle.getJSONObject("release_authorisation").getJSONArray("keys")
            val ids = mutableListOf<String>()
            for (index in 0 until keys.length()) {
                val key = keys.getJSONObject(index)
                val id = key.getString("kid")
                require(id.isNotBlank() && id !in ids) { "Release root key IDs are missing or duplicated." }
                require(id !in revokedIds) { "Revoked release root cannot be approved." }
                require(key.optString("alg") == "ES256" &&
                    key.optString("purpose") == "release-authorisation") {
                    "Release-authorisation key has an unsupported algorithm or purpose."
                }
                decodeP256Spki(key.getString("public_key_pem"))
                ids += id
            }
            require(ids.isNotEmpty()) { "No release-authorisation root is available for owner approval." }
            return ids.sorted()
        }

        /** Derive the local master-keyset descriptor from an already accepted bundle. */
        fun masterKeysetDigestFromCanonicalBundle(canonicalBundle: ByteArray): String {
            val bundle = JSONObject(canonicalBundle.toString(Charsets.UTF_8))
            val master = bundle.getJSONObject("master_keyset")
            val signing = master.getJSONObject("signing")
            val agreement = master.getJSONObject("key_agreement")
            require(signing.optString("alg") == "ES256" &&
                agreement.optString("alg") == "ECDH-ES")
            val signingRaw = decodeP256Spki(signing.getString("public_key_pem")).copyOfRange(27, 91)
            val agreementRaw = decodeP256Spki(agreement.getString("public_key_pem")).copyOfRange(27, 91)
            return MasterKeysetDigest.compute(
                signing.getString("kid"), "ES256", signingRaw,
                agreement.getString("kid"), "ECDH-ES", agreementRaw,
                master.getString("hardware_assurance")
            )
        }

        fun fromVerifiedCandidate(
            prepared: OwnerBootstrapHttpClient.PreparedBootstrapState,
            rootKeyId: String
        ): OwnerBootstrapApprovalContext {
            require(rootKeyId.isNotBlank())
            require(rootKeyId in availableReleaseRootKeyIds(prepared)) {
                "Selected release root is not an eligible, non-revoked candidate."
            }
            val snapshot = prepared.snapshot
            val bundleDigest = sha256(snapshot.canonicalBundle)
            require(hex(bundleDigest) == snapshot.bundleSha256 &&
                MessageDigest.isEqual(bundleDigest, prepared.anchor.bundleSha256) &&
                prepared.anchor.ownerId == snapshot.ownerId &&
                prepared.anchor.sequence.toString() == snapshot.sequence) {
                "Candidate bundle is not bound to the verified registry anchor."
            }
            require(listOf("root.json", "timestamp.json", "snapshot.json", "targets.json")
                .all { it in prepared.verifiedTufMetadata }) {
                "Verified TUF metadata is incomplete."
            }

            val bundle = JSONObject(snapshot.canonicalBundle.toString(Charsets.UTF_8))
            require(bundle.optString("owner_id") == snapshot.ownerId)
            val releaseKeys = bundle.getJSONObject("release_authorisation").getJSONArray("keys")
            val matches = (0 until releaseKeys.length()).map { releaseKeys.getJSONObject(it) }
                .filter { it.optString("kid") == rootKeyId }
            require(matches.size == 1) { "Selected release root is missing or ambiguous." }
            val root = matches.single()
            require(root.optString("alg") == "ES256" &&
                root.optString("purpose") == "release-authorisation") {
                "Selected key is not an ES256 release-authorisation root."
            }

            val rootDer = decodeP256Spki(root.getString("public_key_pem"))
            val rootFingerprint = sha256(rootDer)
            val keysetDigest = masterKeysetDigestFromCanonicalBundle(snapshot.canonicalBundle)
            val expiry = bundle.getString("expires_at")
            // This is the bundle expiry; the current schema does not declare a
            // separate per-key expiry, so the UI labels it explicitly.
            Instant.parse(expiry)

            val details = OwnerFingerprintApprovalPrompt.RootDetails(
                role = "release-authorisation",
                keyId = rootKeyId,
                algorithm = "ES256",
                bundleFingerprintSha256 = snapshot.bundleSha256,
                fingerprintSha256 = hex(rootFingerprint),
                provenance = "Selected from the canonical bundle authenticated by the pinned registry anchor and verified TUF metadata",
                permittedPurpose = "release-authorisation",
                forbiddenPurposes = "Any purpose other than release-authorisation",
                expiresAtUtc = "Bundle expiry (no separate key expiry): $expiry"
            )
            return OwnerBootstrapApprovalContext(
                details,
                rootFingerprint,
                snapshot.ownerId,
                snapshot.canonicalBundle.copyOf(),
                keysetDigest,
                snapshot.bundleSha256
            )
        }

        private fun decodeP256Spki(pem: String): ByteArray {
            val body = pem.replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .filterNot(Char::isWhitespace)
            val der = Base64.getDecoder().decode(body)
            require(der.size == 91 && der.copyOfRange(0, P256_SPKI_PREFIX.size).contentEquals(P256_SPKI_PREFIX))
            val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(der))
            require(key is ECPublicKey && key.params.curve.field.fieldSize == 256)
            return der
        }

        private fun sha256(value: ByteArray): ByteArray =
            MessageDigest.getInstance("SHA-256").digest(value)

        private fun hex(value: ByteArray): String =
            value.joinToString("") { "%02x".format(it.toInt() and 0xff) }

        private fun hex(value: String): ByteArray =
            ByteArray(value.length / 2) { index ->
                value.substring(index * 2, index * 2 + 2).toInt(16).toByte()
            }
    }
}

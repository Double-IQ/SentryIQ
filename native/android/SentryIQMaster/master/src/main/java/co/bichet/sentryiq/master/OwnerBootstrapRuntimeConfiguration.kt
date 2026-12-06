package co.bichet.sentryiq.master

import android.content.Context
import java.security.KeyFactory
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.AlgorithmParameters
import java.security.spec.X509EncodedKeySpec
import java.security.cert.Certificate

/**
 * Independently provisioned bootstrap trust configuration.
 *
 * This object is intentionally not constructible from a bootstrap API response.
 * An application must supply the immutable owner ID, registry signer public-key
 * pins and an explicit TEE attestation policy through its own trusted provider.
 */
class OwnerBootstrapRuntimeConfiguration private constructor(
    val expectedOwnerId: String,
    trustedSignerKeys: List<RegistryAnchorSignerKey>,
    private val teeAttestationPolicy: (
        List<Certificate>,
        List<Certificate>,
        ByteArray
    ) -> Boolean
) {
    private val signerPins = trustedSignerKeys.map { key ->
        key.copy(subjectPublicKeyInfoDer = key.subjectPublicKeyInfoDer.copyOf())
    }

    fun createTrustStateStore(context: Context): ProtectedTrustStateStore =
        ProtectedTrustStateStore(
            context.applicationContext,
            expectedOwnerId,
            signerPins.map { it.copy(subjectPublicKeyInfoDer = it.subjectPublicKeyInfoDer.copyOf()) }
        )

    fun createMasterKeyStore(): AndroidKeystoreMasterKeyStore =
        AndroidKeystoreMasterKeyStore(teeAttestationPolicy = teeAttestationPolicy)

    /**
     * Builds the continuity transport exclusively from the same independently
     * provisioned registry signer pins used by the protected trust store.
     * No server response can add or replace a signer pin.
     */
    fun createIdentityContinuityClient(
        context: Context,
        baseUrl: java.net.URL,
        cookies: java.net.CookieManager
    ): OwnerIdentityContinuityHttpClient {
        val pinnedKeys = signerPins.associate { key ->
            val pem = "-----BEGIN PUBLIC KEY-----\\n" +
                java.util.Base64.getMimeEncoder(64, byteArrayOf(10))
                    .encodeToString(key.subjectPublicKeyInfoDer) +
                "\\n-----END PUBLIC KEY-----"
            key.keyId to pem
        }
        val verifier = OwnerIdentityContinuityEnvelopeVerifier(pinnedKeys)
        val sequenceStore = ProtectedOwnerContinuitySequenceStore(context.applicationContext)
        return OwnerIdentityContinuityHttpClient(
            baseUrl = baseUrl,
            cookies = cookies,
            verifier = verifier,
            expectedOwnerId = expectedOwnerId,
            sequenceStore = sequenceStore
        )
    }

    companion object {
        /**
         * Validate provisioned values before they can reach trust-store or key-store
         * construction. Empty, duplicate, wrong-role, wrong-algorithm and non-P256
         * registry pins are rejected rather than silently accepted.
         */
        fun fromProvisioned(
            expectedOwnerId: String,
            trustedSignerKeys: List<RegistryAnchorSignerKey>,
            teeAttestationPolicy: (
                List<Certificate>,
                List<Certificate>,
                ByteArray
            ) -> Boolean
        ): OwnerBootstrapRuntimeConfiguration {
            require(validIdentifier(expectedOwnerId, 256)) {
                "An independently provisioned immutable owner ID is required."
            }
            require(trustedSignerKeys.isNotEmpty()) {
                "At least one independently provisioned registry signer pin is required."
            }
            val seen = mutableSetOf<String>()
            trustedSignerKeys.forEach { key ->
                require(validIdentifier(key.keyId, 128) && seen.add(key.keyId)) {
                    "Registry signer key IDs must be valid and unique."
                }
                require(key.role == "registry-anchor" && key.algorithm == "ES256") {
                    "Registry signer pins must use the registry-anchor ES256 role."
                }
                require(isP256Spki(key.subjectPublicKeyInfoDer)) {
                    "Registry signer public-key pin must be a valid P-256 SPKI key."
                }
            }
            return OwnerBootstrapRuntimeConfiguration(
                expectedOwnerId,
                trustedSignerKeys,
                teeAttestationPolicy
            )
        }

        private fun validIdentifier(value: String, maxLength: Int): Boolean =
            value.length in 1..maxLength && value.matches(Regex("^[A-Za-z0-9._:-]+$"))

        private fun isP256Spki(encoded: ByteArray): Boolean = try {
            val key = KeyFactory.getInstance("EC")
                .generatePublic(X509EncodedKeySpec(encoded))
            if (key is ECPublicKey) {
                val expected = AlgorithmParameters.getInstance("EC").apply {
                    init(ECGenParameterSpec("secp256r1"))
                }.getParameterSpec(ECParameterSpec::class.java)
                val actual = key.params
                actual.curve.field == expected.curve.field &&
                    actual.curve.a == expected.curve.a &&
                    actual.curve.b == expected.curve.b &&
                    actual.generator == expected.generator &&
                    actual.order == expected.order &&
                    actual.cofactor == expected.cofactor
            } else {
                false
            }
        } catch (_: Exception) {
            false
        }
    }
}

/** Application-owned source of independently provisioned bootstrap configuration. */
interface OwnerBootstrapRuntimeConfigurationProvider {
    /** Null means the application has not provisioned bootstrap trust; callers must fail closed. */
    fun load(): OwnerBootstrapRuntimeConfiguration?

    /** Must come from durable owner/device continuity evidence, never from key absence alone. */
    fun identityContinuityStatus(): IdentityContinuityStatus
}

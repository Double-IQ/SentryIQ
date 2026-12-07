package co.bichet.sentryiq.master

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import org.json.JSONArray
import org.json.JSONObject
import android.security.keystore.StrongBoxUnavailableException
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import javax.crypto.KeyAgreement
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Android master-key adapter. API 31+ is the initial floor because AGREE_KEY and
 * KeyInfo.securityLevel are required to distinguish hardware assurance reliably.
 *
 * TEE acceptance is deliberately delegated to an app-supplied attestation policy.
 * That policy must validate the complete Android key-attestation chain, challenge,
 * verified boot state, patch levels, app identity and approved device policy.
 */
class AndroidKeystoreMasterKeyStore private constructor(
    private val aliasPrefix: String,
    private val teeAttestationPolicy: (List<java.security.cert.Certificate>, List<java.security.cert.Certificate>, ByteArray) -> Boolean,
    private val beforeFirstKeyGeneration: (() -> Unit)?
) {
    constructor(
        aliasPrefix: String = "co.bichet.sentryiq.master",
        teeAttestationPolicy: (List<java.security.cert.Certificate>, List<java.security.cert.Certificate>, ByteArray) -> Boolean
    ) : this(aliasPrefix, teeAttestationPolicy, null)

    /** Test-only fault injection at the persisted-marker / first-key boundary. */
    internal constructor(
        aliasPrefix: String,
        teeAttestationPolicy: (List<java.security.cert.Certificate>, List<java.security.cert.Certificate>, ByteArray) -> Boolean,
        beforeFirstKeyGeneration: () -> Unit,
        testOnly: Unit
    ) : this(aliasPrefix, teeAttestationPolicy, beforeFirstKeyGeneration)
    data class PublicKeyDescriptor(val kid: String, val alg: String, val publicKeyPem: String)
    data class PublicKeySet(
        val signing: PublicKeyDescriptor,
        val keyAgreement: PublicKeyDescriptor,
        val hardwareAssurance: String,
        val deviceKeysetDigest: String
    )

    /** Opaque handle for one Keystore-backed, per-use authenticated signature. */
    class SigningOperation internal constructor(internal val signature: Signature) {
        /** Supply this exact object to BiometricPrompt.CryptoObject. */
        val cryptoObjectSignature: Signature get() = signature
    }

    sealed class StoreException(message: String) : Exception(message) {
        class IncompleteKeyset : StoreException("Master keyset is incomplete; recovery is required.")
        class UnsupportedHardware : StoreException("No approved hardware-backed Android Keystore tier is available.")
        class UnqualifiedTee : StoreException("TEE attestation did not satisfy the configured device policy.")
        class InvalidKey : StoreException("Stored master key material is invalid.")
    }

    private val signingAlias = "$aliasPrefix.signing.v1"
    private val agreementAlias = "$aliasPrefix.agreement.v1"
    private val setupMarkerAlias = "$aliasPrefix.identity-setup-in-progress.v1"
    private companion object {
        // All adapter instances in this process must serialize marker transitions
        // with signing and key-agreement operations for the same lifecycle domain.
        val processLock = Any()
    }

    /**
     * Read-only lifecycle probe. It distinguishes a genuinely empty Keystore from
     * a partial or unusable identity and never creates, repairs, or replaces keys.
     */
    fun lifecycleKeysetStatus(): MasterKeysetStatus = synchronized(processLock) {
        try {
            val store = keyStore()
            if (store.containsAlias(setupMarkerAlias)) return@synchronized MasterKeysetStatus.INCOMPLETE
            val hasSigning = store.containsAlias(signingAlias)
            val hasAgreement = store.containsAlias(agreementAlias)
            when {
                !hasSigning && !hasAgreement -> MasterKeysetStatus.ABSENT
                !hasSigning || !hasAgreement -> MasterKeysetStatus.INCOMPLETE
                runCatching { loadExisting() }.isSuccess -> MasterKeysetStatus.COMPLETE
                else -> MasterKeysetStatus.INCOMPLETE
            }
        } catch (_: Exception) {
            // Provider/Keystore failures are not evidence of a fresh install.
            // Fail closed so lifecycle evaluation enters recovery, never first run.
            MasterKeysetStatus.INCOMPLETE
        }
    }

    /** Reads existing keys only. It never creates or replaces a missing identity. */
    fun loadExisting(): PublicKeySet = synchronized(processLock) {
        val store = keyStore()
        if (store.containsAlias(setupMarkerAlias)) throw StoreException.IncompleteKeyset()
        val signing = store.getEntry(signingAlias, null) as? KeyStore.PrivateKeyEntry
        val agreement = store.getEntry(agreementAlias, null) as? KeyStore.PrivateKeyEntry
        if (signing == null || agreement == null) throw StoreException.IncompleteKeyset()
        describe(signing.certificate.publicKey.encoded, agreement.certificate.publicKey.encoded,
            assurance(signing, agreement))
    }

    /**
     * Coordinator-only first-run operation. A verified server reservation challenge
     * is mandatory and is included in both Android Key Attestation certificates.
     */
    internal fun createInitialMasterKeyset(attestationChallenge: ByteArray): PublicKeySet {
        if (attestationChallenge.size != 32) throw StoreException.InvalidKey()
        return synchronized(processLock) {
        val store = keyStore()
        if (store.containsAlias(setupMarkerAlias)) throw StoreException.IncompleteKeyset()
        val hasSigning = store.containsAlias(signingAlias)
        val hasAgreement = store.containsAlias(agreementAlias)
        if (hasSigning || hasAgreement) {
            if (hasSigning && hasAgreement) return@synchronized loadExisting()
            throw StoreException.IncompleteKeyset()
        }

        val challenge = attestationChallenge.copyOf()
        if (challenge.size != 32) throw StoreException.InvalidKey()
        try {
            createSetupMarker(store)
            beforeFirstKeyGeneration?.invoke()
            generate(signingAlias, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY, challenge)
            generate(agreementAlias, KeyProperties.PURPOSE_AGREE_KEY, challenge)
            // Reload both entries from Android Keystore; never trust only the generated KeyPair objects.
            val signingEntry = store.getEntry(signingAlias, null) as? KeyStore.PrivateKeyEntry
                ?: throw StoreException.IncompleteKeyset()
            val agreementEntry = store.getEntry(agreementAlias, null) as? KeyStore.PrivateKeyEntry
                ?: throw StoreException.IncompleteKeyset()
            val level = assurance(signingEntry, agreementEntry)
            if (level == "android-tee-qualified") {
                val signingChain = store.getCertificateChain(signingAlias)?.toList().orEmpty()
                val agreementChain = store.getCertificateChain(agreementAlias)?.toList().orEmpty()
                if (!teeAttestationPolicy(signingChain, agreementChain, challenge)) throw StoreException.UnqualifiedTee()
            }
            val keyset = describe(
                signingEntry.certificate.publicKey.encoded,
                agreementEntry.certificate.publicKey.encoded,
                level
            )
            // Remove the in-progress marker only after both keys are reloaded and qualified.
            store.deleteEntry(setupMarkerAlias)
            keyset
        } catch (error: Throwable) {
            // Once the marker is durable, every failure requires explicit recovery.
            // Do not infer that a retry is safe from currently absent key aliases:
            // provider failures can occur between marker persistence and key creation.
            throw error
        }
        }
    }

    /**
     * Builds the server activation proof from the exact existing keyset and its
     * Android Key Attestation certificate chains. Private keys never leave Keystore.
     * The server remains responsible for validating chain roots, challenge binding,
     * verified boot, patch levels, app identity and device policy.
     */
    fun createActivationProof(): JSONObject = synchronized(processLock) {
        val keyset = loadExisting()
        val store = keyStore()
        fun encodedChain(alias: String, expectedPem: String): JSONArray {
            val chain = store.getCertificateChain(alias)?.toList().orEmpty()
            if (chain.isEmpty()) throw StoreException.InvalidKey()
            val body = expectedPem.replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "").filterNot(Char::isWhitespace)
            val expectedDer = try {
                android.util.Base64.decode(body, android.util.Base64.DEFAULT)
            } catch (_: Exception) {
                throw StoreException.InvalidKey()
            }
            if (!chain.first().publicKey.encoded.contentEquals(expectedDer)) {
                throw StoreException.InvalidKey()
            }
            return JSONArray().apply {
                chain.forEach { certificate ->
                    val der = try { certificate.encoded }
                    catch (_: Exception) { throw StoreException.InvalidKey() }
                    put(android.util.Base64.encodeToString(
                        der,
                        android.util.Base64.URL_SAFE or android.util.Base64.NO_WRAP or android.util.Base64.NO_PADDING
                    ))
                }
            }
        }
        val signingChain = encodedChain(signingAlias, keyset.signing.publicKeyPem)
        val agreementChain = encodedChain(agreementAlias, keyset.keyAgreement.publicKeyPem)
        // Keep the proof's public evidence shape aligned with the server verifier:
        // verify_platform_identity_evidence receives proof.attestation_chains.
        val chains = JSONObject()
            .put("signing", signingChain)
            .put("agreement", agreementChain)
        val evidence = JSONObject()
            .put("format", "android-key-attestation-x509-v1")
            .put("attestation_chains", chains)
            .put("reported_hardware_assurance", keyset.hardwareAssurance)
            .put("device_keyset_digest", keyset.deviceKeysetDigest)
        JSONObject()
            .put("proof_kind", "android-key-attestation")
            .put("signing_public_key_pem", keyset.signing.publicKeyPem)
            .put("agreement_public_key_pem", keyset.keyAgreement.publicKeyPem)
            .put("hardware_assurance", keyset.hardwareAssurance)
            .put("device_keyset_digest", keyset.deviceKeysetDigest)
            .put("attestation_chains", chains)
            .put("platform_evidence", evidence)
    }

    /**
     * Prepares a per-use authenticated signing operation.
     *
     * Pass the returned Signature to BiometricPrompt.CryptoObject, then call
     * completeSigningOperation() with the authenticated Signature from the
     * successful AuthenticationResult. A generic biometric check performed
     * separately from this CryptoObject is not sufficient for this key policy.
     */
    fun beginSigningOperation(message: ByteArray): SigningOperation = synchronized(processLock) {
        val operation = Signature.getInstance("SHA256withECDSA")
        operation.initSign(privateKey(signingAlias))
        operation.update(message)
        SigningOperation(operation)
    }

    /** Completes only the exact Signature instance returned by an authenticated CryptoObject. */
    fun completeSigningOperation(operation: SigningOperation, authenticatedSignature: Signature): ByteArray = synchronized(processLock) {
        // Serialize the final signing boundary with setup-marker creation.
        if (keyStore().containsAlias(setupMarkerAlias)) throw StoreException.IncompleteKeyset()
        if (authenticatedSignature !== operation.signature) {
            throw StoreException.InvalidKey()
        }
        derEcdsaToLowSJose(authenticatedSignature.sign())
    }

    /** P-256 ECDH followed by HKDF-SHA256; raw ECDH output is not returned. */
    fun deriveKey(peerSubjectPublicKeyInfo: ByteArray, salt: ByteArray, info: ByteArray): ByteArray = synchronized(processLock) {
        val peer = java.security.KeyFactory.getInstance("EC")
            .generatePublic(java.security.spec.X509EncodedKeySpec(peerSubjectPublicKeyInfo))
        val agreement = KeyAgreement.getInstance("ECDH")
        agreement.init(privateKey(agreementAlias))
        agreement.doPhase(peer, true)
        hkdfSha256(agreement.generateSecret(), salt, info, 32)
    }

    private fun createSetupMarker(store: KeyStore) {
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, "AndroidKeyStore")
        val spec = KeyGenParameterSpec.Builder(
            setupMarkerAlias,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
        )
            .setKeySize(256)
            .setDigests(KeyProperties.DIGEST_SHA256)
            .build()
        generator.init(spec)
        generator.generateKey()
    }
    private fun generate(alias: String, purposes: Int, challenge: ByteArray): KeyPair {
        val generator = KeyPairGenerator.getInstance("EC", "AndroidKeyStore")
        fun spec(strongBox: Boolean) = KeyGenParameterSpec.Builder(alias, purposes)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL)
            .setAttestationChallenge(challenge)
            .apply { if (strongBox && Build.VERSION.SDK_INT >= 28) setIsStrongBoxBacked(true) }
            .build()

        if (Build.VERSION.SDK_INT >= 28) {
            try {
                generator.initialize(spec(true))
                return generator.generateKeyPair()
            } catch (_: StrongBoxUnavailableException) {
                // Fall through only for genuine StrongBox unavailability.
            }
        }
        generator.initialize(spec(false))
        val pair = generator.generateKeyPair()
        val info = keyInfo(pair.private)
        if (info.securityLevel != KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT) {
            throw StoreException.UnsupportedHardware()
        }
        return pair
    }

    private fun assurance(signing: KeyStore.PrivateKeyEntry, agreement: KeyStore.PrivateKeyEntry): String {
        val a = keyInfo(signing.privateKey).securityLevel
        val b = keyInfo(agreement.privateKey).securityLevel
        if (a != b) throw StoreException.UnsupportedHardware()
        return when (a) {
            KeyProperties.SECURITY_LEVEL_STRONGBOX -> "android-strongbox"
            KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "android-tee-qualified"
            else -> throw StoreException.UnsupportedHardware()
        }
    }

    private fun keyInfo(key: java.security.PrivateKey): KeyInfo {
        val factory = java.security.KeyFactory.getInstance(key.algorithm, "AndroidKeyStore")
        return factory.getKeySpec(key, KeyInfo::class.java)
    }

    private fun privateKey(alias: String): java.security.PrivateKey {
        if (keyStore().containsAlias(setupMarkerAlias)) throw StoreException.IncompleteKeyset()
        val entry = keyStore().getEntry(alias, null) as? KeyStore.PrivateKeyEntry
            ?: throw StoreException.IncompleteKeyset()
        return entry.privateKey
    }

    private fun keyStore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun describe(signingDer: ByteArray, agreementDer: ByteArray, assurance: String): PublicKeySet {
        if (signingDer.contentEquals(agreementDer)) throw StoreException.InvalidKey()
        val signingRaw = rawPublicKey(signingDer)
        val agreementRaw = rawPublicKey(agreementDer)
        val signing = descriptor("master-signing", "ES256", signingDer, signingRaw)
        val agreement = descriptor("master-key-agreement", "ECDH-ES", agreementDer, agreementRaw)
        val digest = MasterKeysetDigest.compute(
            signing.kid, "ES256", signingRaw,
            agreement.kid, "ECDH-ES", agreementRaw,
            assurance
        )
        return PublicKeySet(signing, agreement, assurance, digest)
    }

    private fun rawPublicKey(der: ByteArray): ByteArray {
        val ec = java.security.KeyFactory.getInstance("EC")
            .generatePublic(java.security.spec.X509EncodedKeySpec(der)) as ECPublicKey
        fun coordinate(value: BigInteger): ByteArray {
            val raw = value.toByteArray().let { if (it.size > 32 && it[0] == 0.toByte()) it.copyOfRange(1, it.size) else it }
            require(raw.size <= 32)
            return ByteArray(32 - raw.size) + raw
        }
        return coordinate(ec.w.affineX) + coordinate(ec.w.affineY)
    }

    private fun descriptor(role: String, alg: String, der: ByteArray, rawPublic: ByteArray): PublicKeyDescriptor {
        val id = MessageDigest.getInstance("SHA-256").digest(rawPublic).joinToString("") { "%02x".format(it) }
        val pemBody = android.util.Base64.encodeToString(der, android.util.Base64.NO_WRAP)
        val pem = "-----BEGIN PUBLIC KEY-----\n" + pemBody.chunked(64).joinToString("\n") + "\n-----END PUBLIC KEY-----\n"
        return PublicKeyDescriptor("$role-$id", alg, pem)
    }

    private fun derEcdsaToLowSJose(der: ByteArray): ByteArray {
        var p = 0
        require(der[p++].toInt() == 0x30)
        val sequenceLength = der[p++].toInt() and 0xff
        require(sequenceLength == der.size - p)
        require(der[p++].toInt() == 0x02)
        val rLength = der[p++].toInt() and 0xff
        val r = BigInteger(1, der.copyOfRange(p, p + rLength)); p += rLength
        require(der[p++].toInt() == 0x02)
        val sLength = der[p++].toInt() and 0xff
        val sValue = BigInteger(1, der.copyOfRange(p, p + sLength))
        val order = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
        require(r.signum() > 0 && r < order && sValue.signum() > 0 && sValue < order)
        val s = if (sValue > order.shiftRight(1)) order.subtract(sValue) else sValue
        return fixed32(r) + fixed32(s)
    }

    private fun fixed32(value: BigInteger): ByteArray {
        val bytes = value.toByteArray().let { if (it.size > 32 && it[0] == 0.toByte()) it.copyOfRange(1, it.size) else it }
        require(bytes.size <= 32)
        return ByteArray(32 - bytes.size) + bytes
    }

    private fun hkdfSha256(input: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        val actualSalt = if (salt.isEmpty()) ByteArray(32) else salt
        val extract = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(actualSalt, "HmacSHA256")) }
        val prk = extract.doFinal(input)
        val output = ByteArrayOutputStreamCompat()
        var previous = ByteArray(0)
        var counter = 1
        while (output.size() < length) {
            val expand = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(prk, "HmacSHA256")) }
            expand.update(previous); expand.update(info); expand.update(counter.toByte())
            previous = expand.doFinal()
            output.write(previous)
            counter++
        }
        return output.toByteArray().copyOf(length)
    }

    private class ByteArrayOutputStreamCompat {
        private val chunks = ArrayList<ByteArray>()
        private var count = 0
        fun write(bytes: ByteArray) { chunks.add(bytes); count += bytes.size }
        fun size() = count
        fun toByteArray() = ByteArray(count).also { out ->
            var offset = 0
            chunks.forEach { it.copyInto(out, offset); offset += it.size }
        }
    }
}

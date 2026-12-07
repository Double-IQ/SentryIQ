package co.bichet.sentryiq.master

import android.util.Base64
import org.json.JSONObject
import java.nio.ByteBuffer
import java.security.KeyFactory
import java.security.PublicKey
import java.security.Signature
import java.security.spec.X509EncodedKeySpec

class OwnerIdentityContinuityEnvelopeVerifier(
    private val pinnedSignerKeys: Map<String, String>
) {
    data class VerifiedRecord(
        val ownerId: String,
        val state: State,
        val sequence: Long,
        val issuedAt: Long,
        val expiresAt: Long,
        val reservationId: String?,
        val reservationChallenge: ByteArray?,
        val activationKeysetDigest: String?,
        val activationSigningSpkiSha256: String?,
        val activationAgreementSpkiSha256: String?,
        val activationAssurance: String?
    )

    enum class State { UNINITIALIZED, SETUP_RESERVED, ACTIVE, RECOVERY_REQUIRED }

    class VerificationException(message: String) : Exception(message)

    fun verify(
        envelopeBytes: ByteArray,
        expectedOwnerId: String,
        nowEpochSeconds: Long,
        minimumSequence: Long = 0
    ): VerifiedRecord {
        val envelope = try { JSONObject(envelopeBytes.toString(Charsets.UTF_8)) }
        catch (_: Exception) { throw VerificationException("Malformed continuity envelope.") }
        if (envelope.optString("protocol") != "SENTRYIQ-OWNER-IDENTITY-CONTINUITY-ENVELOPE-V1") {
            throw VerificationException("Unsupported continuity envelope protocol.")
        }
        val signerKid = envelope.optString("signer_kid")
        val pem = pinnedSignerKeys[signerKid] ?: throw VerificationException("Unknown continuity response signer.")
        val payload = decodeBase64Url(envelope.optString("payload_base64url"))
        val signature = decodeBase64Url(envelope.optString("signature"))
        if (signature.size != 64) throw VerificationException("Malformed continuity response signature.")

        val publicKey = parseP256PublicKey(pem)
        val transcript = DOMAIN + ByteBuffer.allocate(4).putInt(payload.size).array() + payload
        val verifier = Signature.getInstance("SHA256withECDSA")
        verifier.initVerify(publicKey)
        verifier.update(transcript)
        if (!verifier.verify(joseToDer(signature))) {
            throw VerificationException("Continuity response signature verification failed.")
        }

        val record = try { JSONObject(payload.toString(Charsets.UTF_8)) }
        catch (_: Exception) { throw VerificationException("Malformed signed continuity payload.") }
        if (record.optString("protocol") != "SENTRYIQ-OWNER-IDENTITY-CONTINUITY-V1"
            || record.optString("owner_id") != expectedOwnerId) {
            throw VerificationException("Continuity payload is not bound to the authenticated owner.")
        }
        val state = try { State.valueOf(record.optString("state")) }
        catch (_: Exception) { throw VerificationException("Unknown continuity state.") }
        val sequence = record.optLong("sequence", -1)
        val issuedAt = record.optLong("issued_at", -1)
        val expiresAt = record.optLong("expires_at", -1)
        if (sequence <= 0 || issuedAt <= 0 || issuedAt > nowEpochSeconds + 5
            || expiresAt <= nowEpochSeconds || expiresAt <= issuedAt || expiresAt - issuedAt > 60) {
            throw VerificationException("Continuity response is stale, expired, or malformed.")
        }
        if (sequence < minimumSequence) throw VerificationException("Continuity response sequence rollback detected.")

        val reservation = record.optJSONObject("reservation")
        val activation = record.optJSONObject("activation")
        val reservationId: String?
        val challenge: ByteArray?
        if (state == State.UNINITIALIZED) {
            if (sequence != 1L || reservation != null || activation != null) {
                throw VerificationException("Invalid uninitialized continuity record.")
            }
            reservationId = null
            challenge = null
        } else {
            reservationId = reservation?.optString("id")
            val encodedChallenge = reservation?.optString("challenge")
            val reservedAt = reservation?.optLong("reserved_at", -1) ?: -1
            if (sequence != (if (state == State.SETUP_RESERVED) 2L else 3L)
                || reservationId?.matches(Regex("^[a-f0-9]{32}$")) != true
                || encodedChallenge.isNullOrBlank()
                || reservedAt <= 0 || reservedAt > issuedAt) {
                throw VerificationException("Invalid continuity reservation record.")
            }
            challenge = decodeBase64Url(encodedChallenge)
            if (challenge.size != 32) throw VerificationException("Invalid reservation challenge length.")
            if (state == State.ACTIVE) {
                val activatedAt = activation?.optLong("activated_at", -1) ?: -1
                val assurance = activation?.optString("assurance")
                if (activation == null
                    || !activation.optString("signing_spki_sha256").matches(Regex("^[a-f0-9]{64}$"))
                    || !activation.optString("agreement_spki_sha256").matches(Regex("^[a-f0-9]{64}$"))
                    || !activation.optString("keyset_sha256").matches(Regex("^[a-f0-9]{64}$"))
                    || !activation.optString("receipt_id").matches(Regex("^[a-f0-9]{32}$"))
                    || assurance !in setOf<String?>("android-strongbox", "android-tee-qualified", "strongbox", "tee", "secure-enclave", "software", "owner-approved")
                    || activatedAt < reservedAt || activatedAt > issuedAt) {
                    throw VerificationException("Invalid active identity record.")
                }
            } else if (activation != null) {
                throw VerificationException("Non-active continuity record contains activation material.")
            }
        }
        return VerifiedRecord(
            ownerId = expectedOwnerId,
            state = state,
            sequence = sequence,
            issuedAt = issuedAt,
            expiresAt = expiresAt,
            reservationId = reservationId,
            reservationChallenge = challenge,
            activationKeysetDigest = activation?.optString("keyset_sha256"),
            activationSigningSpkiSha256 = activation?.optString("signing_spki_sha256"),
            activationAgreementSpkiSha256 = activation?.optString("agreement_spki_sha256"),
            activationAssurance = activation?.optString("assurance")
        )
    }

    private fun parseP256PublicKey(pem: String): PublicKey {
        val body = pem.replace("-----BEGIN PUBLIC KEY-----", "")
            .replace("-----END PUBLIC KEY-----", "").replace(Regex("\\s+"), "")
        val der = try { Base64.decode(body, Base64.DEFAULT) }
        catch (_: Exception) { throw VerificationException("Malformed pinned signer key.") }
        return try {
            KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(der))
        } catch (_: Exception) {
            throw VerificationException("Invalid pinned P-256 signer key.")
        }
    }

    private fun decodeBase64Url(value: String): ByteArray {
        if (!value.matches(Regex("^[A-Za-z0-9_-]+$"))) throw VerificationException("Malformed base64url value.")
        return try { Base64.decode(value, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING) }
        catch (_: Exception) { throw VerificationException("Malformed base64url value.") }
    }

    private fun joseToDer(signature: ByteArray): ByteArray {
        fun integer(bytes: ByteArray): ByteArray {
            var start = 0
            while (start < bytes.size - 1 && bytes[start] == 0.toByte()) start++
            var value = bytes.copyOfRange(start, bytes.size)
            if ((value[0].toInt() and 0x80) != 0) value = byteArrayOf(0) + value
            return byteArrayOf(0x02, value.size.toByte()) + value
        }
        val r = integer(signature.copyOfRange(0, 32))
        val s = integer(signature.copyOfRange(32, 64))
        val body = r + s
        return byteArrayOf(0x30, body.size.toByte()) + body
    }

    companion object {
        private val DOMAIN = "SENTRYIQ-OWNER-IDENTITY-CONTINUITY-RESPONSE-V1\n".toByteArray(Charsets.UTF_8)
    }
}

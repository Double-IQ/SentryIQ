package co.bichet.sentryiq.master

import java.util.Base64
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.nio.ByteBuffer
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec

class OwnerIdentityContinuityEnvelopeVerifierTest {
    private fun base64Url(bytes: ByteArray): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    private fun derToJose(der: ByteArray): ByteArray {
        var offset = 2
        if ((der[1].toInt() and 0xff) >= 0x80) offset += (der[1].toInt() and 0x7f)
        offset += 2
        val rLength = der[offset - 1].toInt() and 0xff
        val r = der.copyOfRange(offset, offset + rLength)
        offset += rLength
        val sLength = der[offset + 1].toInt() and 0xff
        val s = der.copyOfRange(offset + 2, offset + 2 + sLength)
        fun fixed(value: ByteArray): ByteArray {
            val stripped = value.dropWhile { it == 0.toByte() }.toByteArray()
            return ByteArray(32 - stripped.size) + stripped
        }
        return fixed(r) + fixed(s)
    }

    private fun signingKeyPair(): KeyPair {
        val generator = KeyPairGenerator.getInstance("EC")
        generator.initialize(ECGenParameterSpec("secp256r1"))
        return generator.generateKeyPair()
    }

    private fun signedEnvelope(
        payloadObject: JSONObject? = null,
        signingPair: KeyPair = signingKeyPair()
    ): Pair<ByteArray, String> {
        val payload = (payloadObject ?: JSONObject()
            .put("protocol", "SENTRYIQ-OWNER-IDENTITY-CONTINUITY-V1")
            .put("owner_id", "owner-test-1")
            .put("state", "UNINITIALIZED")
            .put("sequence", 1)
            .put("issued_at", 10_000)
            .put("expires_at", 10_060))
            .toString().toByteArray(Charsets.UTF_8)
        val domain = "SENTRYIQ-OWNER-IDENTITY-CONTINUITY-RESPONSE-V1\n".toByteArray(Charsets.UTF_8)
        val transcript = domain + ByteBuffer.allocate(4).putInt(payload.size).array() + payload
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(signingPair.private)
        signer.update(transcript)
        val jose = derToJose(signer.sign())
        val pem = "-----BEGIN PUBLIC KEY-----\n" +
            Base64.getMimeEncoder().encodeToString(signingPair.public.encoded) +
            "-----END PUBLIC KEY-----\n"
        val envelope = JSONObject()
            .put("protocol", "SENTRYIQ-OWNER-IDENTITY-CONTINUITY-ENVELOPE-V1")
            .put("payload_base64url", base64Url(payload))
            .put("signer_kid", "continuity-test-key")
            .put("signature", base64Url(jose))
            .toString().toByteArray(Charsets.UTF_8)
        return envelope to pem
    }

    @Test
    fun verifiesPinnedOwnerBoundUninitializedResponse() {
        val (envelope, pem) = signedEnvelope()
        val verifier = OwnerIdentityContinuityEnvelopeVerifier(mapOf("continuity-test-key" to pem))
        val record = verifier.verify(envelope, "owner-test-1", 10_010)
        assertEquals(OwnerIdentityContinuityEnvelopeVerifier.State.UNINITIALIZED, record.state)
        assertEquals(1L, record.sequence)
    }

    @Test
    fun rejectsWrongOwnerUnknownSignerAndSequenceRollback() {
        val (envelope, pem) = signedEnvelope()
        val verifier = OwnerIdentityContinuityEnvelopeVerifier(mapOf("continuity-test-key" to pem))
        assertThrows(OwnerIdentityContinuityEnvelopeVerifier.VerificationException::class.java) {
            verifier.verify(envelope, "other-owner", 10_010)
        }
        assertThrows(OwnerIdentityContinuityEnvelopeVerifier.VerificationException::class.java) {
            verifier.verify(envelope, "owner-test-1", 10_010, minimumSequence = 2)
        }
        val unknown = OwnerIdentityContinuityEnvelopeVerifier(emptyMap())
        assertThrows(OwnerIdentityContinuityEnvelopeVerifier.VerificationException::class.java) {
            unknown.verify(envelope, "owner-test-1", 10_010)
        }
    }
    @Test
    fun rejectsActiveRecordsWithUnsupportedAssuranceOrInconsistentTimestamps() {
        val reservation = JSONObject()
            .put("id", "a".repeat(32))
            .put("challenge", base64Url(ByteArray(32) { 7 }))
            .put("reserved_at", 10_001)
        val activation = JSONObject()
            .put("signing_spki_sha256", "1".repeat(64))
            .put("agreement_spki_sha256", "2".repeat(64))
            .put("keyset_sha256", "3".repeat(64))
            .put("assurance", "android-strongbox")
            .put("receipt_id", "4".repeat(32))
            .put("activated_at", 10_002)
        val base = JSONObject()
            .put("protocol", "SENTRYIQ-OWNER-IDENTITY-CONTINUITY-V1")
            .put("owner_id", "owner-test-1")
            .put("state", "ACTIVE")
            .put("sequence", 3)
            .put("issued_at", 10_003)
            .put("expires_at", 10_063)
            .put("reservation", reservation)
            .put("activation", activation)
        val signingPair = signingKeyPair()
        val (_, pem) = signedEnvelope(signingPair = signingPair)
        val verifier = OwnerIdentityContinuityEnvelopeVerifier(mapOf("continuity-test-key" to pem))

        val valid = signedEnvelope(base, signingPair)
        assertEquals(
            OwnerIdentityContinuityEnvelopeVerifier.State.ACTIVE,
            verifier.verify(valid.first, "owner-test-1", 10_010).state
        )

        val unsupported = JSONObject(base.toString())
        unsupported.getJSONObject("activation").put("assurance", "client-claimed-hardware")
        val unsupportedEnvelope = signedEnvelope(unsupported, signingPair)
        assertThrows(OwnerIdentityContinuityEnvelopeVerifier.VerificationException::class.java) {
            verifier.verify(unsupportedEnvelope.first, "owner-test-1", 10_010)
        }

        val futureActivation = JSONObject(base.toString())
        futureActivation.getJSONObject("activation").put("activated_at", 10_004)
        val futureEnvelope = signedEnvelope(futureActivation, signingPair)
        assertThrows(OwnerIdentityContinuityEnvelopeVerifier.VerificationException::class.java) {
            verifier.verify(futureEnvelope.first, "owner-test-1", 10_010)
        }

        val futureReservation = JSONObject(base.toString())
        futureReservation.getJSONObject("reservation").put("reserved_at", 10_004)
        val reservationEnvelope = signedEnvelope(futureReservation, signingPair)
        assertThrows(OwnerIdentityContinuityEnvelopeVerifier.VerificationException::class.java) {
            verifier.verify(reservationEnvelope.first, "owner-test-1", 10_010)
        }
    }

}

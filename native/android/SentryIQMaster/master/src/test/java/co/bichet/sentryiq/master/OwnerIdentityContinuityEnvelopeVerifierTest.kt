package co.bichet.sentryiq.master

import android.util.Base64
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.nio.ByteBuffer
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec

class OwnerIdentityContinuityEnvelopeVerifierTest {
    private fun base64Url(bytes: ByteArray): String =
        Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)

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

    private fun signedEnvelope(): Pair<ByteArray, String> {
        val generator = KeyPairGenerator.getInstance("EC")
        generator.initialize(ECGenParameterSpec("secp256r1"))
        val pair = generator.generateKeyPair()
        val payload = JSONObject()
            .put("protocol", "SENTRYIQ-OWNER-IDENTITY-CONTINUITY-V1")
            .put("owner_id", "owner-test-1")
            .put("state", "UNINITIALIZED")
            .put("sequence", 1)
            .put("issued_at", 10_000)
            .put("expires_at", 10_060)
            .toString().toByteArray(Charsets.UTF_8)
        val domain = "SENTRYIQ-OWNER-IDENTITY-CONTINUITY-RESPONSE-V1\n".toByteArray(Charsets.UTF_8)
        val transcript = domain + ByteBuffer.allocate(4).putInt(payload.size).array() + payload
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(pair.private)
        signer.update(transcript)
        val jose = derToJose(signer.sign())
        val pem = "-----BEGIN PUBLIC KEY-----\n" +
            Base64.encodeToString(pair.public.encoded, Base64.DEFAULT) +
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
        val record = org.junit.Assert.assertDoesNotThrow {
            verifier.verify(envelope, "owner-test-1", 10_010)
        }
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
}

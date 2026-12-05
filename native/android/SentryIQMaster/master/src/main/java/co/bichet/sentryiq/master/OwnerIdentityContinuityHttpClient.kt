package co.bichet.sentryiq.master

import org.json.JSONObject
import java.net.CookieManager
import java.net.URI
import java.net.URL
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import javax.net.ssl.HttpsURLConnection

/** Independently provisioned ES256 response-signing key. Never load this from the API. */
data class OwnerContinuitySignerPin(
    val keyId: String,
    val subjectPublicKeyInfoDer: ByteArray
)

/**
 * Native client for the monotonic owner identity-continuity API.
 *
 * It verifies the exact response bytes against an independently provisioned
 * P-256 signer pin before exposing any lifecycle state. Transport success,
 * JSON flags, and local key absence are never treated as continuity evidence.
 */
class OwnerIdentityContinuityHttpClient(
    baseUrl: URL,
    private val cookies: CookieManager,
    expectedOwnerId: String,
    trustedSignerPins: List<OwnerContinuitySignerPin>,
    private val connectTimeoutMillis: Int = 15_000,
    private val readTimeoutMillis: Int = 20_000,
    private val nowEpochSeconds: () -> Long = { System.currentTimeMillis() / 1000L }
) {
    data class VerifiedStatus(
        val ownerId: String,
        val state: String,
        val sequence: Long,
        val issuedAt: Long,
        val expiresAt: Long,
        val reservationId: String?,
        val reservationChallenge: String?
    ) {
        val identityContinuity: IdentityContinuityStatus
            get() = when (state) {
                "UNINITIALIZED" -> IdentityContinuityStatus.NEVER_INITIALIZED
                "SETUP_RESERVED", "ACTIVE", "RECOVERY_REQUIRED" ->
                    IdentityContinuityStatus.PREVIOUSLY_INITIALIZED
                else -> IdentityContinuityStatus.UNKNOWN
            }
    }

    data class Reservation(
        val status: VerifiedStatus,
        val reservationId: String,
        val challenge: ByteArray
    )

    class ClientException(message: String, cause: Throwable? = null) : Exception(message, cause)

    private val endpoint: URL
    private val pins: Map<String, ECPublicKey>

    init {
        require(baseUrl.protocol.equals("https", true) && baseUrl.userInfo == null &&
            baseUrl.query == null && baseUrl.ref == null)
        require(expectedOwnerId.matches(Regex("^[A-Za-z0-9._:-]{1,256}$")))
        require(trustedSignerPins.isNotEmpty())
        val parsed = linkedMapOf<String, ECPublicKey>()
        trustedSignerPins.forEach { pin ->
            require(pin.keyId.matches(Regex("^[A-Za-z0-9._-]{1,128}$")) && pin.keyId !in parsed)
            val key = KeyFactory.getInstance("EC")
                .generatePublic(X509EncodedKeySpec(pin.subjectPublicKeyInfoDer.copyOf())) as? ECPublicKey
                ?: throw IllegalArgumentException("Continuity signer pin is not an EC public key.")
            require(isP256(key)) { "Continuity signer pin must be a P-256 key." }
            parsed[pin.keyId] = key
        }
        this.expectedOwnerId = expectedOwnerId
        this.pins = parsed
        endpoint = URL(baseUrl.toString().trimEnd('/') + "/api/owner-identity-continuity.php")
    }

    private val expectedOwnerId: String

    fun fetchStatus(): VerifiedStatus = verifyEnvelope(request("GET", null, null))

    fun reserve(csrfToken: String): Reservation {
        val response = verifyEnvelope(request("POST", JSONObject().put("action", "reserve"), csrfToken))
        if (response.state != "SETUP_RESERVED") {
            throw ClientException("Continuity service did not return a setup reservation.")
        }
        val id = response.reservationId ?: throw ClientException("Setup reservation ID is missing.")
        val encodedChallenge = response.reservationChallenge
            ?: throw ClientException("Setup reservation challenge is missing.")
        val challenge = decodeBase64Url(encodedChallenge)
        if (challenge.size != 32) throw ClientException("Setup reservation challenge has an invalid size.")
        return Reservation(response, id, challenge)
    }

    /** Proof fields are opaque to transport; the server's configured verifier owns their semantics. */
    fun activate(reservationId: String, proof: JSONObject, csrfToken: String): VerifiedStatus {
        if (!reservationId.matches(Regex("^[a-f0-9]{32}$"))) {
            throw ClientException("Setup reservation identifier is malformed.")
        }
        val body = JSONObject()
            .put("action", "activate")
            .put("reservation_id", reservationId)
            .put("proof", proof)
        val status = verifyEnvelope(request("POST", body, csrfToken))
        if (status.state != "ACTIVE" || status.reservationId != reservationId) {
            throw ClientException("Activation response does not match the pending reservation.")
        }
        return status
    }

    private fun verifyEnvelope(envelope: JSONObject): VerifiedStatus {
        if (envelope.optString("protocol") != "SENTRYIQ-OWNER-IDENTITY-CONTINUITY-ENVELOPE-V1") {
            throw ClientException("Owner continuity response protocol is unsupported.")
        }
        val payloadBytes = decodeBase64Url(envelope.optString("payload_base64url"))
        if (payloadBytes.isEmpty() || payloadBytes.size > 32_768) {
            throw ClientException("Owner continuity payload size is invalid.")
        }
        val signerId = envelope.optString("signer_kid")
        val publicKey = pins[signerId] ?: throw ClientException("Owner continuity response signer is not pinned.")
        val signatureBytes = decodeBase64Url(envelope.optString("signature"))
        if (signatureBytes.size != 64) throw ClientException("Owner continuity signature size is invalid.")
        val transcript = DOMAIN + ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN)
            .putInt(payloadBytes.size).array() + payloadBytes
        val verifier = Signature.getInstance("SHA256withECDSA")
        verifier.initVerify(publicKey)
        verifier.update(transcript)
        if (!verifier.verify(rawEcdsaToDer(signatureBytes))) {
            throw ClientException("Owner continuity response signature verification failed.")
        }

        val payload = try { JSONObject(payloadBytes.toString(Charsets.UTF_8)) }
        catch (error: Exception) { throw ClientException("Owner continuity payload is invalid JSON.", error) }
        if (payload.optString("protocol") != "SENTRYIQ-OWNER-IDENTITY-CONTINUITY-V1" ||
            payload.optString("owner_id") != expectedOwnerId) {
            throw ClientException("Owner continuity payload is not bound to the provisioned owner.")
        }
        val issuedAt = payload.optLong("issued_at", -1)
        val expiresAt = payload.optLong("expires_at", -1)
        val now = nowEpochSeconds()
        if (issuedAt <= 0 || expiresAt <= issuedAt || expiresAt - issuedAt > 60 ||
            issuedAt > now + 5 || now >= expiresAt) {
            throw ClientException("Owner continuity response is expired or has an invalid lifetime.")
        }
        val sequence = payload.optLong("sequence", -1)
        if (sequence <= 0) throw ClientException("Owner continuity sequence is invalid.")
        val state = payload.optString("state")
        if (state !in setOf("UNINITIALIZED", "SETUP_RESERVED", "ACTIVE", "RECOVERY_REQUIRED")) {
            throw ClientException("Owner continuity state is unknown.")
        }
        val reservation = payload.optJSONObject("reservation")
        val reservationId = reservation?.optString("id")?.takeIf { it.matches(Regex("^[a-f0-9]{32}$")) }
        val challenge = reservation?.optString("challenge")?.takeIf { it.matches(Regex("^[A-Za-z0-9_-]{43}$")) }
        if (state != "UNINITIALIZED" && (reservationId == null || challenge == null)) {
            throw ClientException("Owner continuity reservation binding is incomplete.")
        }
        return VerifiedStatus(expectedOwnerId, state, sequence, issuedAt, expiresAt, reservationId, challenge)
    }

    private fun request(method: String, body: JSONObject?, csrfToken: String?): JSONObject {
        val connection = (endpoint.openConnection() as? HttpsURLConnection)
            ?: throw ClientException("Owner continuity endpoint must use HTTPS.")
        try {
            connection.requestMethod = method
            connection.useCaches = false
            connection.instanceFollowRedirects = false
            connection.connectTimeout = connectTimeoutMillis
            connection.readTimeout = readTimeoutMillis
            connection.setRequestProperty("Accept", "application/json")
            cookies.get(URI(endpoint.toString()), emptyMap()).forEach { (name, values) ->
                values.forEach { value -> connection.addRequestProperty(name, value) }
            }
            if (body != null) {
                if (csrfToken.isNullOrBlank()) throw ClientException("Authenticated CSRF token is required.")
                connection.doOutput = true
                connection.setRequestProperty("Content-Type", "application/json")
                connection.setRequestProperty("X-CSRF-TOKEN", csrfToken)
                connection.outputStream.use { it.write(body.toString().toByteArray(Charsets.UTF_8)) }
            }
            val status = connection.responseCode
            val finalUrl = connection.url
            if (status != 200 || !finalUrl.protocol.equals("https", true) ||
                !finalUrl.host.equals(endpoint.host, true) || finalUrl.port != endpoint.port ||
                finalUrl.path != endpoint.path || finalUrl.query != null) {
                throw ClientException("Owner continuity endpoint returned an invalid HTTP response.")
            }
            val headers = mutableMapOf<String, List<String>>()
            connection.headerFields.forEach { (name, values) ->
                if (name != null && values != null) headers[name] = values
            }
            cookies.put(URI(endpoint.toString()), headers)
            if (!(connection.contentType ?: "").lowercase().startsWith("application/json")) {
                throw ClientException("Owner continuity endpoint did not return JSON.")
            }
            val bytes = connection.inputStream.use { input ->
                val output = java.io.ByteArrayOutputStream()
                val buffer = ByteArray(2048)
                var total = 0
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    total += count
                    if (total > 65_536) throw ClientException("Owner continuity response exceeds its size limit.")
                    output.write(buffer, 0, count)
                }
                output.toByteArray()
            }
            return JSONObject(bytes.toString(Charsets.UTF_8))
        } catch (error: ClientException) {
            throw error
        } catch (error: Exception) {
            throw ClientException("Owner continuity transport failed.", error)
        } finally {
            connection.disconnect()
        }
    }

    private fun decodeBase64Url(value: String): ByteArray {
        if (!value.matches(Regex("^[A-Za-z0-9_-]+$"))) throw ClientException("Base64url value is malformed.")
        val decoded = try { Base64.getUrlDecoder().decode(value) }
        catch (error: IllegalArgumentException) { throw ClientException("Base64url value is invalid.", error) }
        if (Base64.getUrlEncoder().withoutPadding().encodeToString(decoded) != value) {
            throw ClientException("Base64url value is not canonical.")
        }
        return decoded
    }

    private fun isP256(key: ECPublicKey): Boolean = try {
        val expected = AlgorithmParameters.getInstance("EC").apply {
            init(ECGenParameterSpec("secp256r1"))
        }.getParameterSpec(ECParameterSpec::class.java)
        val actual = key.params
        actual.curve.field == expected.curve.field && actual.curve.a == expected.curve.a &&
            actual.curve.b == expected.curve.b && actual.generator == expected.generator &&
            actual.order == expected.order && actual.cofactor == expected.cofactor
    } catch (_: Exception) {
        false
    }

    private fun rawEcdsaToDer(raw: ByteArray): ByteArray {
        if (raw.size != 64) throw ClientException("ES256 signature must be 64 bytes.")
        fun integer(value: ByteArray): ByteArray {
            var start = 0
            while (start < value.size - 1 && value[start] == 0.toByte()) start++
            var magnitude = value.copyOfRange(start, value.size)
            if ((magnitude[0].toInt() and 0x80) != 0) magnitude = byteArrayOf(0) + magnitude
            return byteArrayOf(0x02, magnitude.size.toByte()) + magnitude
        }
        val body = integer(raw.copyOfRange(0, 32)) + integer(raw.copyOfRange(32, 64))
        return byteArrayOf(0x30, body.size.toByte()) + body
    }

    companion object {
        private const val DOMAIN = "SENTRYIQ-OWNER-IDENTITY-CONTINUITY-RESPONSE-V1\n"
    }
}

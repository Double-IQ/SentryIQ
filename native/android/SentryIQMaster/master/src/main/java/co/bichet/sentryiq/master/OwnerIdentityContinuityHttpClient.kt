package co.bichet.sentryiq.master

import org.json.JSONObject
import java.net.CookieManager
import java.net.URI
import java.net.URL
import javax.net.ssl.HttpsURLConnection

/** Authenticated same-origin transport; all responses are independently signature-verified. */
class OwnerIdentityContinuityHttpClient(
    baseUrl: URL,
    private val cookies: CookieManager,
    private val verifier: OwnerIdentityContinuityEnvelopeVerifier,
    private val expectedOwnerId: String,
    private val sequenceStore: ProtectedOwnerContinuitySequenceStore? = null,
    private val connectTimeoutMillis: Int = 15_000,
    private val readTimeoutMillis: Int = 20_000
) {
    class ClientException(message: String, cause: Throwable? = null, val httpStatus: Int? = null) : Exception(message, cause)
    private val endpoint: URL

    init {
        require(baseUrl.protocol.equals("https", true))
        require(baseUrl.userInfo == null && baseUrl.query == null && baseUrl.ref == null)
        endpoint = URL(baseUrl.toString().trimEnd('/') + "/api/owner-identity-continuity.php")
    }

    fun fetchStatus(nowEpochSeconds: Long = System.currentTimeMillis() / 1000L, minimumSequence: Long = 0) =
        verify(request("GET", null, null), nowEpochSeconds, minimumSequence)

    fun reserve(csrfToken: String, nowEpochSeconds: Long = System.currentTimeMillis() / 1000L, minimumSequence: Long = 0) =
        verify(request("POST", JSONObject().put("action", "reserve"), csrfToken), nowEpochSeconds, minimumSequence)

    fun activate(
        reservationId: String,
        proof: JSONObject,
        csrfToken: String,
        nowEpochSeconds: Long = System.currentTimeMillis() / 1000L,
        minimumSequence: Long = 0
    ) = verify(
        request("POST", JSONObject().put("action", "activate").put("reservation_id", reservationId).put("proof", proof), csrfToken),
        nowEpochSeconds,
        minimumSequence
    )

    private fun verify(bytes: ByteArray, now: Long, minimumSequence: Long): OwnerIdentityContinuityEnvelopeVerifier.VerifiedRecord = try {
        // Combine the caller's floor with durable device-local replay protection.
        val durableFloor = sequenceStore?.load() ?: 0L
        val record = verifier.verify(bytes, expectedOwnerId, now, maxOf(minimumSequence, durableFloor))
        // Persist only after signature, owner binding, schema, and freshness checks pass.
        if (record.sequence > durableFloor) sequenceStore?.save(record.sequence)
        record
    } catch (error: Exception) {
        throw ClientException("Owner identity continuity response was not trusted or its sequence could not be persisted.", error)
    }

    private fun request(method: String, body: JSONObject?, csrfToken: String?): ByteArray {
        val connection = endpoint.openConnection() as? HttpsURLConnection
            ?: throw ClientException("Identity continuity endpoint must use HTTPS.")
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
            if (!finalUrl.protocol.equals("https", true) || !finalUrl.host.equals(endpoint.host, true)
                || finalUrl.port != endpoint.port || finalUrl.path != endpoint.path || finalUrl.query != null) {
                throw ClientException("Identity continuity endpoint redirected outside the authenticated origin.")
            }
            val responseHeaders = mutableMapOf<String, List<String>>()
            connection.headerFields.forEach { (name, values) ->
                if (name != null && values != null) responseHeaders[name] = values
            }
            cookies.put(URI(endpoint.toString()), responseHeaders)
            if (status != 200) throw ClientException("Identity continuity endpoint returned HTTP $status.", httpStatus = status)
            if (!(connection.contentType ?: "").lowercase().startsWith("application/json")) {
                throw ClientException("Identity continuity endpoint did not return JSON.")
            }
            return connection.inputStream.use { input ->
                val output = java.io.ByteArrayOutputStream()
                val buffer = ByteArray(4096)
                var total = 0
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    total += count
                    if (total > 32_768) throw ClientException("Identity continuity response exceeds its size limit.")
                    output.write(buffer, 0, count)
                }
                output.toByteArray()
            }
        } catch (error: ClientException) {
            throw error
        } catch (error: Exception) {
            throw ClientException("Identity continuity transport failed.", error)
        } finally {
            connection.disconnect()
        }
    }
}

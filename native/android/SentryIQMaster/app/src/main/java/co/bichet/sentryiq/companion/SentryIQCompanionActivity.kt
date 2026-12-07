package co.bichet.sentryiq.companion

import android.os.Bundle
import android.app.AlertDialog
import android.webkit.WebChromeClient
import android.webkit.WebView
import android.webkit.WebViewClient
import android.webkit.WebResourceRequest
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import androidx.fragment.app.FragmentActivity
import co.bichet.sentryiq.master.OwnerBootstrapHttpClient
import co.bichet.sentryiq.master.OwnerBootstrapFlowController
import co.bichet.sentryiq.master.OwnerBootstrapRuntimeConfigurationProvider
import co.bichet.sentryiq.master.MasterKeysetStatus
import co.bichet.sentryiq.master.OwnerMasterIdentitySetupCoordinator
import java.security.MessageDigest
import java.util.Base64
import java.net.CookieManager
import java.net.URL
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.util.concurrent.Executors

/**
 * Minimal native companion shell. Authentication remains on the same-origin
 * SentryIQ web surface; only its named HttpOnly session cookie is bridged to
 * the in-memory native bootstrap transport.
 */
class SentryIQCompanionActivity : FragmentActivity() {
    companion object {
        private const val SENTRYIQ_ORIGIN = "https://sentryiq.bichet.co.za"
        private const val SESSION_COOKIE_META = "sentryiq-session-cookie-name"
    }

    private lateinit var webView: WebView
    private lateinit var nativeCookies: CookieManager
    private var sessionCookieName: String? = null
    private var nativeSessionReady = false
    private var awaitingServerLockConfirmation = false
    private val bootstrapExecutor = Executors.newSingleThreadExecutor()
    private lateinit var status: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        nativeCookies = CookieManager()

        status = TextView(this).apply {
            text = "Sign in to SentryIQ to begin secure bootstrap."
            setPadding(20, 12, 20, 12)
        }
        val checkSession = Button(this).apply {
            text = "Check secure bootstrap session"
            setOnClickListener { checkAuthenticatedBootstrapSession() }
        }
        val startBootstrap = Button(this).apply {
            text = "Start owner bootstrap"
            setOnClickListener { startOwnerBootstrap() }
        }
        val setupMaster = Button(this).apply {
            text = "Set up master device"
            setOnClickListener { setupMasterIdentity() }
        }
        val lock = Button(this).apply {
            text = "Lock & sign out"
            setOnClickListener { lockWebVault() }
        }
        webView = WebView(this).apply {
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.allowFileAccess = false
            settings.allowContentAccess = false
            settings.javaScriptCanOpenWindowsAutomatically = false
            settings.mixedContentMode = android.webkit.WebSettings.MIXED_CONTENT_NEVER_ALLOW
            settings.safeBrowsingEnabled = true
            webChromeClient = WebChromeClient()
            webViewClient = object : WebViewClient() {
                override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                    // Keep the authenticated surface pinned to the configured HTTPS origin.
                    return !isSameOrigin(request.url.toString())
                }

                override fun onPageFinished(view: WebView, url: String) {
                    super.onPageFinished(view, url)
                    captureSessionCookieName(view, url)
                    confirmServerLockResult(view, url)
                }
            }
        }

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(status)
            addView(checkSession)
            addView(startBootstrap)
            addView(setupMaster)
            addView(lock)
            addView(webView, LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f
            ))
        }
        setContentView(root)
        webView.loadUrl(SENTRYIQ_ORIGIN)
    }

    private fun captureSessionCookieName(view: WebView, pageUrl: String) {
        if (!isSameOrigin(pageUrl)) {
            clearNativeSession("Session bridge cleared after leaving the SentryIQ origin.")
            return
        }
        // This state is rendered by PHP from the server-side vault session. It is
        // not inferred from a URL or accepted from a JavaScript-to-native message.
        view.evaluateJavascript(
            """(function(){var e=document.querySelector('meta[name="sentryiq-vault-auth-state"]');return e?e.content:null;})()"""
        ) { authState ->
            val authenticated = authState?.trim('"') == "authenticated"
            view.evaluateJavascript(
                """(function(){var e=document.querySelector('meta[name="$SESSION_COOKIE_META"]');return e?e.content:null;})()"""
            ) { encodedName ->
                val name = encodedName?.trim('"')?.takeIf {
                    it.matches(Regex("^[A-Za-z0-9_-]{1,64}$"))
                }
                if (name != null) sessionCookieName = name
                if (!authenticated) {
                    clearNativeSession("SentryIQ vault is locked. Native session cleared.")
                    return@evaluateJavascript
                }
                if (name == null) {
                    clearNativeSession("Authenticated page did not expose a valid session-cookie name.")
                    return@evaluateJavascript
                }
                val synchronized = OwnerBootstrapHttpClient.synchronizeAuthenticatedSessionCookie(
                    view, URL(SENTRYIQ_ORIGIN), name, nativeCookies
                )
                nativeSessionReady = synchronized
                status.text = if (synchronized) {
                    "Authenticated SentryIQ session bridged to native transport."
                } else {
                    "SentryIQ is authenticated, but its native session bridge is unavailable."
                }
            }
        }
    }

    /**
     * Confirm the copied cookie is accepted by the authenticated bootstrap API.
     * The returned snapshot is deliberately discarded here: it remains untrusted
     * until separately pinned registry and TUF verification plus owner approval.
     */
    private fun checkAuthenticatedBootstrapSession() {
        val name = sessionCookieName
        if (name == null || !isSameOrigin(webView.url ?: "")) {
            clearNativeSession("Sign in to SentryIQ before checking the bootstrap session.")
            return
        }
        val synchronized = OwnerBootstrapHttpClient.synchronizeAuthenticatedSessionCookie(
            webView, URL(SENTRYIQ_ORIGIN), name, nativeCookies
        )
        if (!synchronized) {
            nativeSessionReady = false
            status.text = "No authenticated SentryIQ session cookie is available."
            return
        }
        status.text = "Checking authenticated bootstrap session…"
        bootstrapExecutor.execute {
            try {
                // A successful response proves only session authentication and API reachability.
                // Never persist, trust, or act on snapshot material in this connectivity check.
                OwnerBootstrapHttpClient(URL(SENTRYIQ_ORIGIN), nativeCookies).fetchSnapshot()
                runOnUiThread {
                    nativeSessionReady = true
                    status.text = "Session authenticated. Trust verification and owner approval are still required."
                }
            } catch (error: OwnerBootstrapHttpClient.ClientException) {
                val response = error.responseBody.orEmpty()
                val sessionMissing = error.httpStatus == 401 ||
                    (error.httpStatus == 403 && response.contains("Authentication required.") &&
                        !response.contains("Fresh authentication required."))
                val freshAuthenticationRequired = error.httpStatus == 403 &&
                    response.contains("Fresh authentication required.")
                runOnUiThread {
                    when {
                        sessionMissing -> clearNativeSession("SentryIQ session is no longer authenticated. Sign in again.")
                        freshAuthenticationRequired -> {
                            nativeSessionReady = false
                            status.text = "Vault authentication is stale. Lock and unlock the vault, then check again."
                        }
                        else -> {
                            nativeSessionReady = false
                            status.text = "Bootstrap session check failed. No trust state was changed."
                        }
                    }
                }
            } catch (_: Exception) {
                runOnUiThread {
                    nativeSessionReady = false
                    status.text = "Bootstrap session check unavailable. No trust state was changed."
                }
            }
        }
    }

    /**
     * Explicit owner-start operation. It is never invoked automatically on
     * first launch, restore, missing keys or partial keyset detection.
     */
    private fun setupMasterIdentity() {
        val provider = application as? OwnerBootstrapRuntimeConfigurationProvider
        if (provider == null) {
            status.text = "Master identity setup is disabled: no app-owned hardware attestation policy is configured."
            return
        }
        val configuration = try {
            provider.load() ?: throw IllegalStateException("Independent owner ID, registry pins and TEE policy are not provisioned.")
        } catch (error: Throwable) {
            status.text = error.message ?: "Master identity configuration is unavailable."
            return
        }
        val keyStore = configuration.createMasterKeyStore()
        val setupCoordinator = OwnerMasterIdentitySetupCoordinator(keyStore)
        val trustStore = try {
            configuration.createTrustStateStore(applicationContext)
        } catch (_: Throwable) {
            status.text = "Protected trust-state inspection failed. Master identity creation is disabled."
            return
        }
        val continuityClient = try {
            configuration.createIdentityContinuityClient(applicationContext, URL(SENTRYIQ_ORIGIN), nativeCookies)
        } catch (_: Throwable) {
            status.text = "Pinned server continuity verification is unavailable. Master identity creation is disabled."
            return
        }
        val continuityRecord = try {
            continuityClient.fetchStatus()
        } catch (_: Throwable) {
            status.text = "Signed server identity continuity could not be verified. Master identity creation is disabled."
            return
        }
        val continuity = co.bichet.sentryiq.master.OwnerIdentityContinuityStatusProvider
            .mapVerifiedState(continuityRecord.state)
        when (setupCoordinator.inspectIdentity()) {
            MasterKeysetStatus.COMPLETE -> {
                try {
                    val existing = setupCoordinator.loadIdentity()
                    val existingReservationId = continuityRecord.reservationId
                    when {
                        continuityRecord.state == co.bichet.sentryiq.master.OwnerIdentityContinuityEnvelopeVerifier.State.ACTIVE &&
                            activationMatches(continuityRecord, existing) -> showMasterIdentity(existing, activated = true)
                        continuityRecord.state == co.bichet.sentryiq.master.OwnerIdentityContinuityEnvelopeVerifier.State.SETUP_RESERVED &&
                            existingReservationId != null -> {
                            showMasterIdentity(existing, activated = false)
                            AlertDialog.Builder(this)
                                .setTitle("Finish master identity activation?")
                                .setMessage("The hardware-backed keys already exist, but the server has not accepted an ACTIVE receipt. Submit their attestation proof to the reserved owner record. Do not create replacement keys.")
                                .setNegativeButton("Not now", null)
                                .setPositiveButton("Complete activation") { _, _ ->
                                    resumeReservedActivation(
                                        existing,
                                        existingReservationId,
                                        keyStore,
                                        continuityClient
                                    )
                                }
                                .show()
                        }
                        else -> status.text = "Local master keys and signed server continuity state do not agree. Recovery is required; keys will not be regenerated."
                    }
                } catch (error: Throwable) {
                    status.text = "Existing master identity cannot be loaded. Recovery is required."
                }
            }
            MasterKeysetStatus.INCOMPLETE -> {
                status.text = "Master identity is partial or invalid. Recovery is required; keys will not be regenerated."
            }
            MasterKeysetStatus.ABSENT -> {
                if (continuity != co.bichet.sentryiq.master.IdentityContinuityStatus.NEVER_INITIALIZED ||
                    trustStore.hasStoredStateMaterial()) {
                    status.text = "Identity continuity is not proven to be first-run, or protected trust material already exists. Recovery is required; keys will not be regenerated."
                    return
                }
                AlertDialog.Builder(this)
                    .setTitle("Create this device's master identity?")
                    .setMessage("This creates separate hardware-backed signing and key-agreement keys in Android Keystore. The private keys cannot be exported. Save the displayed public fingerprints in your independent owner record. This action is never repeated automatically.")
                    .setNegativeButton("Cancel", null)
                    .setPositiveButton("Create master identity") { _, _ ->
                        if (!isSameOrigin(webView.url ?: "")) {
                            status.text = "A same-origin authenticated SentryIQ session is required for continuity reservation."
                            return@setPositiveButton
                        }
                        webView.evaluateJavascript(
                            """(function(){var e=document.querySelector('meta[name="csrf-token"]');return e&&e.content?e.content:null;})()"""
                        ) { encodedToken ->
                            val csrf = encodedToken?.trim('"')?.takeIf {
                                it.matches(Regex("^[A-Za-z0-9_-]{32,128}$"))
                            }
                            if (csrf == null) {
                                status.text = "A valid server CSRF token is required. No reservation or keys were created."
                                return@evaluateJavascript
                            }
                            status.text = "Reserving first-run identity with the SentryIQ authority…"
                            bootstrapExecutor.execute {
                                try {
                                    val reservation = continuityClient.reserve(csrf)
                                    if (reservation.state != co.bichet.sentryiq.master.OwnerIdentityContinuityEnvelopeVerifier.State.SETUP_RESERVED ||
                                        reservation.reservationId == null) {
                                        throw OwnerMasterIdentitySetupCoordinator.SetupException(
                                            "Server did not return a verified setup reservation. No master keys were created."
                                        )
                                    }
                                    val reservationId = reservation.reservationId
                                        ?: throw OwnerMasterIdentitySetupCoordinator.SetupException(
                                            "Server reservation omitted its identifier. No master keys were created."
                                        )
                                    val reservationChallenge = reservation.reservationChallenge
                                        ?: throw OwnerMasterIdentitySetupCoordinator.SetupException(
                                            "Server reservation omitted its challenge. No master keys were created."
                                        )
                                    val confirmation = setupCoordinator.issueConfirmationTokenAfterOwnerAction()
                                    val keyset = setupCoordinator.createAfterOwnerConfirmation(
                                        confirmation,
                                        continuity,
                                        trustStore,
                                        reservationChallenge
                                    )
                                    activateReservedIdentity(
                                        keyset,
                                        reservationId,
                                        keyStore,
                                        continuityClient,
                                        csrf
                                    )
                                    runOnUiThread { showMasterIdentity(keyset, activated = true) }
                                } catch (error: Throwable) {
                                    runOnUiThread {
                                        status.text = error.message?.take(240)
                                            ?: "Setup did not complete. If keys were created, the reservation remains pending; do not regenerate them."
                                    }
                                }
                            }
                        }
                    }
                    .show()
            }
        }
    }

    private fun spkiFingerprint(pem: String): String {
        val body = pem.replace("-----BEGIN PUBLIC KEY-----", "")
            .replace("-----END PUBLIC KEY-----", "")
            .filterNot(Char::isWhitespace)
        val der = Base64.getMimeDecoder().decode(body)
        return MessageDigest.getInstance("SHA-256").digest(der)
            .joinToString("") { "%02x".format(it.toInt() and 0xff) }
    }

    private fun activationMatches(
        record: co.bichet.sentryiq.master.OwnerIdentityContinuityEnvelopeVerifier.VerifiedRecord,
        keyset: co.bichet.sentryiq.master.AndroidKeystoreMasterKeyStore.PublicKeySet
    ): Boolean =
        record.activationKeysetDigest == keyset.deviceKeysetDigest &&
            record.activationSigningSpkiSha256 == spkiFingerprint(keyset.signing.publicKeyPem) &&
            record.activationAgreementSpkiSha256 == spkiFingerprint(keyset.keyAgreement.publicKeyPem) &&
            record.activationAssurance == keyset.hardwareAssurance

    private fun activateReservedIdentity(
        keyset: co.bichet.sentryiq.master.AndroidKeystoreMasterKeyStore.PublicKeySet,
        reservationId: String,
        keyStore: co.bichet.sentryiq.master.AndroidKeystoreMasterKeyStore,
        continuityClient: co.bichet.sentryiq.master.OwnerIdentityContinuityHttpClient,
        csrf: String
    ) {
        val active = continuityClient.activate(reservationId, keyStore.createActivationProof(), csrf)
        if (active.state != co.bichet.sentryiq.master.OwnerIdentityContinuityEnvelopeVerifier.State.ACTIVE ||
            !activationMatches(active, keyset)) {
            throw OwnerMasterIdentitySetupCoordinator.SetupException(
                "Server did not return a signed ACTIVE receipt matching this exact device keyset."
            )
        }
    }

    private fun resumeReservedActivation(
        keyset: co.bichet.sentryiq.master.AndroidKeystoreMasterKeyStore.PublicKeySet,
        reservationId: String,
        keyStore: co.bichet.sentryiq.master.AndroidKeystoreMasterKeyStore,
        continuityClient: co.bichet.sentryiq.master.OwnerIdentityContinuityHttpClient
    ) {
        if (!isSameOrigin(webView.url ?: "")) {
            status.text = "A same-origin authenticated session is required to finish activation."
            return
        }
        webView.evaluateJavascript(
            """(function(){var e=document.querySelector('meta[name="csrf-token"]');return e&&e.content?e.content:null;})()"""
        ) { encodedToken ->
            val csrf = encodedToken?.trim('"')?.takeIf {
                it.matches(Regex("^[A-Za-z0-9_-]{32,128}$"))
            }
            if (csrf == null) {
                status.text = "A valid server CSRF token is required. The reserved keys remain activation-pending."
                return@evaluateJavascript
            }
            status.text = "Submitting existing key attestation for server activation…"
            bootstrapExecutor.execute {
                try {
                    activateReservedIdentity(keyset, reservationId, keyStore, continuityClient, csrf)
                    runOnUiThread { showMasterIdentity(keyset, activated = true) }
                } catch (error: Throwable) {
                    runOnUiThread {
                        status.text = error.message?.take(240)
                            ?: "Activation remains pending. Existing keys were not replaced."
                    }
                }
            }
        }
    }

    private fun showMasterIdentity(
        keyset: co.bichet.sentryiq.master.AndroidKeystoreMasterKeyStore.PublicKeySet,
        activated: Boolean
    ) {
        val message = listOf(
            "Hardware assurance: ${keyset.hardwareAssurance}",
            "Signing key ID: ${keyset.signing.kid}",
            "Signing SPKI SHA-256: ${spkiFingerprint(keyset.signing.publicKeyPem)}",
            "Key-agreement ID: ${keyset.keyAgreement.kid}",
            "Key-agreement SPKI SHA-256: ${spkiFingerprint(keyset.keyAgreement.publicKeyPem)}",
            "Device keyset digest: ${keyset.deviceKeysetDigest}",
            "",
            if (activated) "The server returned a signed ACTIVE receipt matching these exact public keys."
            else "The server reservation is durable, but activation is pending. This is not yet an ACTIVE owner identity."
        ).joinToString("\n")
        AlertDialog.Builder(this)
            .setTitle(if (activated) "Master identity active" else "Master key material — activation pending")
            .setMessage(message)
            .setPositiveButton("I have recorded the fingerprints", null)
            .show()
        status.text = if (activated) {
            "Owner master identity is ACTIVE. The signed server receipt matches this device keyset."
        } else {
            "Hardware-backed master keys exist, but server activation is pending. Do not regenerate these keys."
        }
    }
    /**
     * Start the native approval flow only when the consuming Application
     * supplies independently provisioned trust configuration. A missing
     * provider or null configuration is an intentional fail-closed outcome.
     */
    private fun startOwnerBootstrap() {
        if (!nativeSessionReady) {
            status.text = "Check the authenticated session first, then start owner bootstrap."
            return
        }
        val provider = application as? OwnerBootstrapRuntimeConfigurationProvider
        if (provider == null) {
            status.text = "Owner bootstrap is not provisioned: the consuming app has no trusted runtime configuration provider."
            return
        }
        val name = sessionCookieName
        if (name == null || !isSameOrigin(webView.url ?: "")) {
            status.text = "An authenticated same-origin SentryIQ session is required."
            return
        }
        if (!OwnerBootstrapHttpClient.synchronizeAuthenticatedSessionCookie(
                webView, URL(SENTRYIQ_ORIGIN), name, nativeCookies
            )) {
            clearNativeSession("Could not synchronize the authenticated SentryIQ session.")
            return
        }

        OwnerBootstrapFlowController(
            URL(SENTRYIQ_ORIGIN),
            nativeCookies,
            provider,
            bootstrapExecutor
        ).start(
            this,
            onStatus = { message -> runOnUiThread { status.text = message } },
            onComplete = { result ->
                runOnUiThread {
                    result.onFailure { error ->
                        val clientError = error as? OwnerBootstrapHttpClient.ClientException
                        val response = clientError?.responseBody.orEmpty()
                        val sessionMissing = clientError?.httpStatus == 401 ||
                            (clientError?.httpStatus == 403 && response.contains("Authentication required.") &&
                                !response.contains("Fresh authentication required."))
                        val freshAuthenticationRequired = clientError?.httpStatus == 403 &&
                            response.contains("Fresh authentication required.")
                        when {
                            sessionMissing -> clearNativeSession("SentryIQ session expired. Sign in again.")
                            freshAuthenticationRequired -> {
                                nativeSessionReady = false
                                status.text = "Vault authentication is stale. Lock and unlock the vault, then start bootstrap again."
                            }
                            else -> status.text = error.message?.take(240)
                                ?: "Owner bootstrap stopped. No trust state was advanced."
                        }
                    }
                    result.onSuccess {
                        status.text = "SentryIQ bootstrap trust state is accepted on this device."
                    }
                }
            }
        )
    }
    /**
     * Submit the web application's CSRF-protected lock/sign-out action.
     * The server clears the PHP session and expires its cookie; clear the
     * separate native cookie jar as well.
     */
    private fun lockWebVault() {
        if (!isSameOrigin(webView.url ?: "")) {
            clearNativeSession("Cannot lock the SentryIQ vault from a non-SentryIQ page.")
            return
        }
        clearNativeSession("Clearing native session and signing out of SentryIQ…")
        webView.evaluateJavascript(
            """(function(){
                var token=document.querySelector('meta[name="csrf-token"]');
                return token && token.content ? token.content : null;
            })()"""
        ) { encodedToken ->
            val csrf = encodedToken?.trim('"')?.takeIf {
                it.matches(Regex("^[A-Za-z0-9_-]{32,128}$"))
            }
            if (csrf == null) {
                status.text = "Native session cleared, but server-side sign-out has no valid CSRF token."
                return@evaluateJavascript
            }
            val body = "csrf_token=${URLEncoder.encode(csrf, "UTF-8")}" +
                "&lock_vault=1"
            awaitingServerLockConfirmation = true
            status.text = "Submitting server-side vault lock…"
            webView.postUrl(
                "$SENTRYIQ_ORIGIN/index.php",
                body.toByteArray(StandardCharsets.UTF_8)
            )
        }
    }

    private fun confirmServerLockResult(view: WebView, pageUrl: String) {
        if (!awaitingServerLockConfirmation || !isSameOrigin(pageUrl)) return
        view.evaluateJavascript(
            """(function(){
                var e=document.querySelector('meta[name="sentryiq-vault-auth-state"]');
                return e?e.content:null;
            })()"""
        ) { state ->
            if (!awaitingServerLockConfirmation) return@evaluateJavascript
            awaitingServerLockConfirmation = false
            if (state?.trim('"') == "locked") {
                status.text = "SentryIQ confirmed the vault is locked. Native session cleared."
            } else {
                status.text = "Server returned a page, but vault lock could not be confirmed. Native session remains cleared."
            }
        }
    }

    private fun isSameOrigin(value: String): Boolean = try {
        val candidate = URL(value)
        candidate.protocol.equals("https", true) &&
            candidate.host.equals(URL(SENTRYIQ_ORIGIN).host, true) &&
            (if (candidate.port < 0) 443 else candidate.port) == 443 &&
            candidate.userInfo == null
    } catch (_: Exception) { false }

    private fun clearNativeSession(message: String) {
        val name = sessionCookieName
        if (name != null) {
            OwnerBootstrapHttpClient.clearNativeSessionCookie(URL(SENTRYIQ_ORIGIN), name, nativeCookies)
        }
        nativeSessionReady = false
        status.text = message
    }

    override fun onStop() {
        clearNativeSession("Native session cleared while the companion is inactive.")
        super.onStop()
    }

    override fun onDestroy() {
        clearNativeSession("Native session cleared.")
        bootstrapExecutor.shutdownNow()
        webView.stopLoading()
        webView.destroy()
        super.onDestroy()
    }
}

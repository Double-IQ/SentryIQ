package co.bichet.sentryiq.companion

import android.os.Bundle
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
import java.net.CookieManager
import java.net.URL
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
        val lock = Button(this).apply {
            text = "Lock SentryIQ vault"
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
                }
            }
        }

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(status)
            addView(checkSession)
            addView(startBootstrap)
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
     * Submit the web application's own CSRF-protected vault-lock action.
     * Clearing the native cookie alone is not equivalent to logging out the WebView.
     */
    private fun lockWebVault() {
        if (!isSameOrigin(webView.url ?: "")) {
            clearNativeSession("Cannot lock the SentryIQ vault from a non-SentryIQ page.")
            return
        }
        clearNativeSession("Clearing native session and locking the SentryIQ vault…")
        webView.evaluateJavascript(
            """(function(){
                var token=document.querySelector('meta[name="csrf-token"]');
                var csrf=token?token.content:null;
                if(!csrf)return false;
                var form=document.createElement('form');
                form.method='POST';
                form.action='/index.php';
                [['csrf_token',csrf],['lock_vault','1']].forEach(function(pair){
                    var input=document.createElement('input');
                    input.type='hidden';input.name=pair[0];input.value=pair[1];
                    form.appendChild(input);
                });
                document.body.appendChild(form);
                form.submit();
                return true;
            })()"""
        ) { submitted ->
            if (submitted != "true") {
                status.text = "Native session cleared, but the web vault lock request could not be submitted."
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

package co.bichet.sentryiq.companion

import android.os.Bundle
import android.view.View
import android.webkit.WebChromeClient
import android.webkit.WebView
import android.webkit.WebViewClient
import android.webkit.WebResourceRequest
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import androidx.fragment.app.FragmentActivity
import co.bichet.sentryiq.master.OwnerBootstrapHttpClient
import java.net.CookieManager
import java.net.URL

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
    private lateinit var status: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        nativeCookies = CookieManager()
        nativeCookies.setAcceptCookie(true)

        status = TextView(this).apply {
            text = "Sign in to SentryIQ to begin secure bootstrap."
            setPadding(20, 12, 20, 12)
        }
        val lock = Button(this).apply {
            text = "Lock native session"
            setOnClickListener { clearNativeSession("Native session locked.") }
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
        // The metadata contains only the cookie identifier, never its secret value.
        view.evaluateJavascript(
            "(function(){var e=document.querySelector('meta[name=\"$SESSION_COOKIE_META\"]');return e?e.content:null;})()"
        ) { encoded ->
            val name = encoded?.trim('"')?.takeIf {
                it.matches(Regex("^[A-Za-z0-9_-]{1,64}$"))
            } ?: return@evaluateJavascript
            sessionCookieName = name
            val synchronized = OwnerBootstrapHttpClient.synchronizeAuthenticatedSessionCookie(
                view, URL(SENTRYIQ_ORIGIN), name, nativeCookies
            )
            nativeSessionReady = synchronized
            status.text = if (synchronized) {
                "Authenticated session bridged to native bootstrap transport."
            } else {
                "SentryIQ page loaded. Sign in to enable native bootstrap."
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
        webView.stopLoading()
        webView.destroy()
        super.onDestroy()
    }
}

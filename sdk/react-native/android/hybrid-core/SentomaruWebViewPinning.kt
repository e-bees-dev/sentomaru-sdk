package br.com.ebees.sentomaru.hybrid

import android.webkit.CookieManager
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import java.io.ByteArrayInputStream

/**
 * #754 (w219): Android glue of [SentomaruWebViewPins]. The app calls it from its own `WebViewClient` (and, for pages
 * with a service worker, from its `ServiceWorkerClient`), before anything else:
 *
 * ```kotlin
 * val pinning = SentomaruWebViewPinning(SentomaruWebViewPins(SentomaruNetworkPins.fromProfileSection(json)))
 * override fun shouldInterceptRequest(view: WebView, request: WebResourceRequest) = pinning.shouldInterceptRequest(request)
 * ```
 *
 * Null means "not a pinned host" (or the pin-set expired): the WebView loads the URL as before. For a pinned host the
 * answer is the one fetched with the pins checked, or an empty 502 with `X-Sentomaru-Pinning-Refused` (never null, so
 * the WebView never sends that request itself while the pin-set is active). The cookies of the WebView's store go with
 * the request and the `Set-Cookie` of the answer goes back to it. WebSocket and requests that do not reach
 * `shouldInterceptRequest` are outside. No test drives this glue (an Android WebView is needed); the logic is in
 * [SentomaruWebViewPins].
 */
class SentomaruWebViewPinning @JvmOverloads constructor(
    private val pins: SentomaruWebViewPins,
    private val cookies: CookieManager? = CookieManager.getInstance(),
) {
    fun shouldInterceptRequest(request: WebResourceRequest): WebResourceResponse? {
        val url = request.url.toString()
        return when (val outcome = pins.fetch(request.method, url, request.requestHeaders ?: emptyMap(), cookies?.getCookie(url))) {
            is SentomaruWebViewPins.Outcome.PassThrough -> null
            is SentomaruWebViewPins.Outcome.Refused -> WebResourceResponse(
                "text/plain", "utf-8", SentomaruWebViewPins.Outcome.Refused.STATUS,
                SentomaruWebViewPins.Outcome.Refused.REASON_PHRASE,
                mapOf(SentomaruWebViewPins.Outcome.Refused.HEADER to outcome.reason, "Cache-Control" to "no-store"),
                ByteArrayInputStream(ByteArray(0)),
            )
            is SentomaruWebViewPins.Outcome.Answer -> {
                cookies?.let { store -> outcome.setCookies.forEach { store.setCookie(url, it) } }
                WebResourceResponse(outcome.mimeType, outcome.charset, outcome.status, outcome.reasonPhrase, outcome.headers, outcome.body)
            }
        }
    }
}

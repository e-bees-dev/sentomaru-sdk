package br.com.ebees.sentomaru.hybrid

import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.IOException
import java.io.InputStream
import java.time.Clock
import javax.net.ssl.SSLException
import javax.net.ssl.SSLPeerUnverifiedException

/**
 * #754 (w219): the `network-pinning` section applied to the requests an Android WebView hands to
 * `WebViewClient.shouldInterceptRequest`, for the pinned hosts only. The WebView has no pinning API of its own
 * (`onReceivedSslError` is called only when the chain already failed), so a request to a pinned host is not left to the
 * WebView: it is fetched here, through an OkHttp client with [SentomaruNetworkPins.applyTo], or refused. The Android
 * glue is [SentomaruWebViewPinning]; this class has no Android type, so it is tested on the JVM.
 *
 * What [fetch] answers, for an http(s) URL whose host is in the section (any other URL is [Outcome.PassThrough], and the
 * WebView loads it as before):
 * - always, also after the expiration: `http` and a host with a trailing dot are [Outcome.Refused] (`cleartext`,
 *   `trailing_dot`), with nothing sent;
 * - after the expiration: anything else is [Outcome.PassThrough] (the WebView's own TLS, the system trust: fail open,
 *   as every other layer);
 * - while the pin-set is active:
 *   - only `GET` and `HEAD` are fetched. `shouldInterceptRequest` does not carry the request body, so any other method
 *     is [Outcome.Refused] (`method`) rather than sent by the WebView without the pin check;
 *   - redirects are not followed and a 3xx answer is refused (`redirect`): a `WebResourceResponse` cannot be a 3xx, and
 *     following it here would show the page content of another URL under the first one;
 *   - a pin mismatch is `pin_mismatch`, another TLS failure `tls`, another I/O failure `network`; nothing of the request
 *     was written in the first two cases (OkHttp checks the pins before writing);
 *   - the answer is [Outcome.Answer] with the status, the headers (without `Set-Cookie`, given apart in
 *     [Outcome.Answer.setCookies], and without the hop-by-hop and transfer headers) and the body stream.
 *
 * Each refusal calls [onRefused] with the reason and the host only (never the path, the query, a header or a cookie).
 * Request headers that would make the server answer something a `WebResourceResponse` cannot carry (conditional
 * `If-*`, `Accept-Encoding`) are not forwarded; OkHttp asks for gzip itself and hands the body decoded.
 */
class SentomaruWebViewPins @JvmOverloads constructor(
    val pins: SentomaruNetworkPins,
    baseBuilder: OkHttpClient.Builder = OkHttpClient.Builder(),
    private val clock: Clock = Clock.systemDefaultZone(),
    private val onRefused: ((reason: String, host: String) -> Unit)? = null,
) {
    private val client: OkHttpClient =
        pins.applyTo(baseBuilder.followRedirects(false).followSslRedirects(false), clock).build()

    sealed class Outcome {
        /** Not a pinned host, or the pin-set expired: return null to the WebView, which loads the URL itself. */
        object PassThrough : Outcome()

        /** Fetched with the pins checked. [setCookies]: the `Set-Cookie` values, for the WebView's cookie store. */
        class Answer(
            val status: Int,
            val reasonPhrase: String,
            val mimeType: String?,
            val charset: String?,
            val headers: Map<String, String>,
            val setCookies: List<String>,
            val body: InputStream,
        ) : Outcome()

        /** Not loaded. The WebView gets an empty [STATUS] answer with the header [HEADER] = [reason]. */
        class Refused(val reason: String) : Outcome() {
            companion object {
                const val STATUS = 502
                const val REASON_PHRASE = "Bad Gateway"
                const val HEADER = "X-Sentomaru-Pinning-Refused"
            }
        }
    }

    /**
     * [headers]: the request headers the WebView gives (`WebResourceRequest.getRequestHeaders`). [cookie]: the `Cookie`
     * value of the WebView's store for [url] (`CookieManager.getCookie`), or null.
     */
    fun fetch(method: String, url: String, headers: Map<String, String>, cookie: String?): Outcome {
        val parsed = url.toHttpUrlOrNull() ?: return Outcome.PassThrough
        val host = parsed.host
        if (pins.domainFor(host) == null) return Outcome.PassThrough
        if (!parsed.isHttps) return refuse("cleartext", host)
        if (host.endsWith(".")) return refuse("trailing_dot", host)
        if (!pins.isActive(clock)) return Outcome.PassThrough
        val verb = method.uppercase()
        if (verb != "GET" && verb != "HEAD") return refuse("method", host)

        val request = Request.Builder().url(parsed).method(verb, null)
        for ((name, value) in headers) if (forwarded(name)) request.header(name, value)
        if (!cookie.isNullOrEmpty()) request.header("Cookie", cookie)

        val response = try {
            client.newCall(request.build()).execute()
        } catch (e: SentomaruPinningRefusedException) {
            return refuse(e.reason, host)
        } catch (e: SSLPeerUnverifiedException) {
            return refuse("pin_mismatch", host)
        } catch (e: SSLException) {
            return refuse("tls", host)
        } catch (e: IOException) {
            return refuse("network", host)
        }
        val status = response.code
        if (status !in 200..299 && status !in 400..599) {
            response.close()
            return refuse(if (status in 300..399) "redirect" else "status", host)
        }
        val out = LinkedHashMap<String, String>()
        val setCookies = ArrayList<String>()
        for (name in response.headers.names()) {
            val lower = name.lowercase()
            if (lower == "set-cookie") {
                setCookies += response.headers.values(name)
                continue
            }
            if (lower in DROPPED_RESPONSE) continue
            out[name] = response.headers.values(name).joinToString(", ")
        }
        val body = response.body!!
        val type = body.contentType()
        return Outcome.Answer(
            status = status,
            reasonPhrase = response.message.ifBlank { defaultPhrase(status) },
            mimeType = type?.let { "${it.type}/${it.subtype}" },
            charset = type?.charset()?.name(),
            headers = out,
            setCookies = setCookies,
            body = body.byteStream(),
        )
    }

    private fun refuse(reason: String, host: String): Outcome {
        onRefused?.invoke(reason, host)
        return Outcome.Refused(reason)
    }

    private companion object {
        /** Not forwarded: set by OkHttp (`Host`, `Connection`, gzip), by [fetch] (`Cookie`), or conditional (a 304 cannot be answered). */
        val DROPPED_REQUEST = setOf(
            "host", "connection", "keep-alive", "proxy-connection", "transfer-encoding", "te", "upgrade", "content-length",
            "accept-encoding", "cookie", "if-none-match", "if-modified-since", "if-match", "if-unmodified-since", "if-range",
        )

        /** Hop-by-hop and transfer headers: the body handed to the WebView is already decoded and not chunked. */
        val DROPPED_RESPONSE = setOf(
            "connection", "keep-alive", "proxy-connection", "transfer-encoding", "te", "trailer", "upgrade",
            "content-encoding", "content-length",
        )

        fun forwarded(name: String) = name.lowercase() !in DROPPED_REQUEST

        /** `WebResourceResponse` refuses an empty reason phrase (an HTTP/2 answer has none). */
        fun defaultPhrase(status: Int) = when (status) {
            200 -> "OK"
            201 -> "Created"
            202 -> "Accepted"
            204 -> "No Content"
            206 -> "Partial Content"
            400 -> "Bad Request"
            401 -> "Unauthorized"
            403 -> "Forbidden"
            404 -> "Not Found"
            429 -> "Too Many Requests"
            500 -> "Internal Server Error"
            502 -> "Bad Gateway"
            503 -> "Service Unavailable"
            else -> if (status < 400) "OK" else "Error"
        }
    }
}

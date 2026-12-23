package br.com.ebees.sentomaru.hybrid

import br.com.ebees.sentomaru.hybrid.SentomaruNetworkPinsTest.Companion.clientTls
import br.com.ebees.sentomaru.hybrid.SentomaruNetworkPinsTest.Companion.leaves
import br.com.ebees.sentomaru.hybrid.SentomaruNetworkPinsTest.Companion.trust
import br.com.ebees.sentomaru.hybrid.SentomaruNetworkPinsTest.CountingServer
import okhttp3.Dns
import okhttp3.OkHttpClient
import org.junit.AfterClass
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import java.net.InetAddress
import java.time.Clock
import java.time.LocalDateTime
import java.time.ZoneId
import java.util.concurrent.TimeUnit

/**
 * #754 (w219): [SentomaruWebViewPins], the logic behind `shouldInterceptRequest`, over real TLS on loopback with the
 * same throwaway PKI as [SentomaruNetworkPinsTest] (leaf `a` pinned, `b` backup, `x` valid chain with a key not pinned;
 * the client trusts only the lab CA). The Android glue ([SentomaruWebViewPinning]) and a real WebView are not exercised.
 */
class SentomaruWebViewPinsTest {
    companion object {
        @BeforeClass @JvmStatic fun pki() = SentomaruNetworkPinsTest.pki()
        @AfterClass @JvmStatic fun cleanup() = SentomaruNetworkPinsTest.cleanup()

        const val PAGE = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nSet-Cookie: s=1; Secure\r\nSet-Cookie: t=2\r\n" +
            "X-App: v\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
    }

    private val zone = ZoneId.of("America/Sao_Paulo")
    private val beforeExpiration = Clock.fixed(LocalDateTime.of(2027, 3, 30, 12, 0).atZone(zone).toInstant(), zone)
    private val afterExpiration = Clock.fixed(LocalDateTime.of(2027, 3, 31, 0, 0, 1).atZone(zone).toInstant(), zone)

    private fun section(includeSubdomains: Boolean = false) =
        """{"version":"1","expiration":"2027-03-31","domains":[{"host":"lab-pin.test","includeSubdomains":$includeSubdomains,
            |"pins":["${leaves["a"]!!.second}"],"backupPins":["${leaves["b"]!!.second}"]}]}""".trimMargin()

    private fun builder() = OkHttpClient.Builder()
        .sslSocketFactory(clientTls.socketFactory, trust)
        .dns(object : Dns { override fun lookup(hostname: String) = listOf(InetAddress.getLoopbackAddress()) })
        .retryOnConnectionFailure(false).callTimeout(10, TimeUnit.SECONDS)

    private val refusals = ArrayList<Pair<String, String>>()

    private fun webView(clock: Clock = beforeExpiration, includeSubdomains: Boolean = false) =
        SentomaruWebViewPins(SentomaruNetworkPins.fromProfileSection(section(includeSubdomains)), builder(), clock) { reason, host ->
            refusals += reason to host
        }

    private val pageHeaders = mapOf(
        "Accept" to "text/html", "X-Requested-With" to "app", "Accept-Encoding" to "br", "If-None-Match" to "\"etag-1\"",
        "Cookie" to "from-headers=1",
    )

    private fun refused(outcome: SentomaruWebViewPins.Outcome): String =
        (outcome as? SentomaruWebViewPins.Outcome.Refused)?.reason ?: throw AssertionError("expected a refusal, got $outcome")

    private fun answer(outcome: SentomaruWebViewPins.Outcome): SentomaruWebViewPins.Outcome.Answer =
        outcome as? SentomaruWebViewPins.Outcome.Answer ?: throw AssertionError("expected an answer, got $outcome")

    @Test fun aGetToThePinnedKeyIsFetchedWithTheWebViewCookiesAndAnsweredWithoutHopHeaders(): Unit =
        CountingServer(leaves["a"]!!.first, PAGE).use { server ->
            val out = answer(webView().fetch("GET", "https://lab-pin.test:${server.port}/app?x=1", pageHeaders, "session=abc"))
            assertEquals(200, out.status)
            assertEquals("OK", out.reasonPhrase)
            assertEquals("text/html", out.mimeType)
            assertEquals("UTF-8", out.charset)
            assertEquals("ok", out.body.readBytes().decodeToString())
            assertEquals(listOf("s=1; Secure", "t=2"), out.setCookies)
            assertEquals("v", out.headers["X-App"])
            assertFalse("Set-Cookie goes to the cookie store, not to the page", out.headers.keys.any { it.equals("Set-Cookie", true) })
            assertFalse(out.headers.keys.any { it.equals("Content-Length", true) || it.equals("Connection", true) })
            val sent = server.text.toString()
            assertTrue(sent.startsWith("GET /app?x=1 HTTP/1.1"))
            assertTrue(sent.contains("X-Requested-With: app"))
            assertTrue("the WebView store's cookie is sent", sent.contains("Cookie: session=abc"))
            assertFalse("the Cookie of the page headers is not", sent.contains("from-headers"))
            assertFalse("a conditional header would bring a 304", sent.contains("etag-1"))
            assertFalse("OkHttp negotiates the encoding itself", sent.contains("Accept-Encoding: br"))
            assertTrue(refusals.isEmpty())
        }

    @Test fun theBackupKeyIsAcceptedAndHeadIsFetched(): Unit = CountingServer(leaves["b"]!!.first).use { server ->
        val out = answer(webView().fetch("HEAD", "https://lab-pin.test:${server.port}/", emptyMap(), null))
        assertEquals(200, out.status)
        assertTrue(server.text.startsWith("HEAD / HTTP/1.1"))
    }

    @Test fun aValidChainForAKeyNotPinnedIsRefusedWithZeroRequestBytesAndAReportWithoutThePath(): Unit =
        CountingServer(leaves["x"]!!.first).use { server ->
            assertEquals("pin_mismatch", refused(webView().fetch("GET", "https://lab-pin.test:${server.port}/secret?token=t", pageHeaders, "session=abc")))
            Thread.sleep(100)
            assertEquals("the handshake reached the server", 1, server.connections.get())
            assertEquals("no byte of the request may reach the peer", 0, server.bytes.get())
            assertEquals(listOf("pin_mismatch" to "lab-pin.test"), refusals)
        }

    /** Negative control: the same key on a host outside the section is left to the WebView, and nothing is fetched here. */
    @Test fun aHostOutsideTheSectionIsLeftToTheWebView(): Unit = CountingServer(leaves["x"]!!.first).use { server ->
        assertSame(SentomaruWebViewPins.Outcome.PassThrough, webView().fetch("GET", "https://other.test:${server.port}/", pageHeaders, null))
        assertSame(SentomaruWebViewPins.Outcome.PassThrough, webView().fetch("GET", "data:text/html,hi", emptyMap(), null))
        assertSame(SentomaruWebViewPins.Outcome.PassThrough, webView().fetch("GET", "about:blank", emptyMap(), null))
        Thread.sleep(100)
        assertEquals(0, server.connections.get())
    }

    @Test fun includeSubdomainsPinsASubdomain(): Unit = CountingServer(leaves["x"]!!.first).use { server ->
        assertEquals("pin_mismatch", refused(webView(includeSubdomains = true).fetch("GET", "https://api.lab-pin.test:${server.port}/", emptyMap(), null)))
        assertSame(SentomaruWebViewPins.Outcome.PassThrough, webView().fetch("GET", "https://api.lab-pin.test:${server.port}/", emptyMap(), null))
    }

    @Test fun aMethodWithABodyIsRefusedBecauseTheWebViewDoesNotHandItOver(): Unit = CountingServer(leaves["a"]!!.first).use { server ->
        for (method in listOf("POST", "PUT", "PATCH", "DELETE", "OPTIONS")) {
            assertEquals(method, "method", refused(webView().fetch(method, "https://lab-pin.test:${server.port}/v1/order", pageHeaders, null)))
        }
        Thread.sleep(100)
        assertEquals(0, server.connections.get())
    }

    @Test fun httpAndATrailingDotAreRefusedBeforeConnectingAlsoAfterTheExpiration(): Unit = CountingServer(null).use { plain ->
        for (clock in listOf(beforeExpiration, afterExpiration)) {
            assertEquals("cleartext", refused(webView(clock).fetch("GET", "http://lab-pin.test:${plain.port}/", emptyMap(), null)))
            assertEquals("trailing_dot", refused(webView(clock).fetch("GET", "https://lab-pin.test.:${plain.port}/", emptyMap(), null)))
        }
        Thread.sleep(100)
        assertEquals(0, plain.connections.get())
    }

    @Test fun afterTheExpirationAnHttpsRequestIsLeftToTheWebView(): Unit = CountingServer(leaves["x"]!!.first).use { server ->
        assertSame(SentomaruWebViewPins.Outcome.PassThrough, webView(afterExpiration).fetch("GET", "https://lab-pin.test:${server.port}/", emptyMap(), null))
        assertSame(SentomaruWebViewPins.Outcome.PassThrough, webView(afterExpiration).fetch("POST", "https://lab-pin.test:${server.port}/", emptyMap(), null))
        Thread.sleep(100)
        assertEquals(0, server.connections.get())
        assertTrue(refusals.isEmpty())
    }

    @Test fun aRedirectIsRefusedAndNotFollowed(): Unit = CountingServer(leaves["a"]!!.first).use { target ->
        val redirect = "HTTP/1.1 302 Found\r\nLocation: https://lab-pin.test:${target.port}/next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        CountingServer(leaves["a"]!!.first, redirect).use { server ->
            assertEquals("redirect", refused(webView().fetch("GET", "https://lab-pin.test:${server.port}/", emptyMap(), null)))
            Thread.sleep(100)
            assertEquals(0, target.connections.get())
        }
    }

    @Test fun anErrorStatusIsHandedToThePage(): Unit =
        CountingServer(leaves["a"]!!.first, "HTTP/1.1 404 \r\nContent-Length: 0\r\nConnection: close\r\n\r\n").use { server ->
            val out = answer(webView().fetch("GET", "https://lab-pin.test:${server.port}/missing", emptyMap(), null))
            assertEquals(404, out.status)
            assertEquals("an empty reason phrase is replaced (WebResourceResponse refuses it)", "Not Found", out.reasonPhrase)
            assertNull(out.mimeType)
        }
}

package br.com.ebees.sentomaru.hybrid

import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.junit.AfterClass
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.KeyFactory
import java.security.KeyStore
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import java.time.Clock
import java.time.LocalDateTime
import java.time.ZoneId
import java.util.Base64
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import kotlin.concurrent.thread

/**
 * G14 over real TLS on loopback (JDK TLS on both ends): a throwaway PKI made by `openssl` at test time (deleted at the
 * end, nothing committed) with a lab CA and leaves `a` (pinned), `b` (backup) and `x` (valid chain, key not pinned).
 * The client trusts only the lab CA, so the refusal of `x` comes from the pin, not from the trust (negative control
 * below). The servers count every application byte they receive after the handshake; only DNS is replaced (every name
 * goes to 127.0.0.1, so SNI and the host name check still use the lab names). The pins are computed by openssl from the
 * private key, independently of OkHttp. The React Native glue ([SentomaruPinnedOkHttpClientFactory]) is not exercised
 * here: React Native is compileOnly in this module, so its classes are not on the test classpath.
 */
class SentomaruNetworkPinsTest {
    companion object {
        internal lateinit var dir: File
        internal lateinit var trust: X509TrustManager
        internal lateinit var clientTls: SSLContext
        internal val leaves = HashMap<String, Pair<SSLContext, String>>()

        @BeforeClass @JvmStatic fun pki() {
            dir = kotlin.io.path.createTempDirectory("sentomaru-g14-").toFile()
            val script = """
                set -euo pipefail
                cd "${dir.path}"
                openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ca.key 2>/dev/null
                openssl req -x509 -new -key ca.key -subj /CN=sentomaru-g14-test-ca -days 2 -out ca.pem \
                  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null
                for n in a b x; do
                  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "${'$'}n.key" 2>/dev/null
                  printf 'subjectAltName=DNS:lab-pin.test,DNS:api.lab-pin.test,DNS:other.test\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' > "${'$'}n.ext"
                  openssl req -new -key "${'$'}n.key" -subj "/CN=${'$'}n" -out "${'$'}n.csr" 2>/dev/null
                  openssl x509 -req -in "${'$'}n.csr" -CA ca.pem -CAkey ca.key -set_serial "0x${'$'}(openssl rand -hex 8)" -days 2 \
                    -extfile "${'$'}n.ext" -out "${'$'}n.pem" 2>/dev/null
                  openssl pkey -in "${'$'}n.key" -pubout -outform DER | openssl dgst -sha256 -binary | openssl base64 -A > "${'$'}n.pin"
                done
            """.trimIndent()
            val p = ProcessBuilder("bash", "-c", script).redirectErrorStream(true).start()
            val out = p.inputStream.readBytes().decodeToString()
            check(p.waitFor() == 0) { "openssl lab PKI failed (openssl is required by this test): $out" }

            val certs = CertificateFactory.getInstance("X.509")
            val ca = File(dir, "ca.pem").inputStream().use { certs.generateCertificate(it) as X509Certificate }
            val anchors = KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null, null); setCertificateEntry("ca", ca) }
            trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(anchors) }
                .trustManagers.single() as X509TrustManager
            clientTls = SSLContext.getInstance("TLS").apply { init(null, arrayOf(trust), SecureRandom()) }

            for (n in listOf("a", "b", "x")) {
                val leaf = File(dir, "$n.pem").inputStream().use { certs.generateCertificate(it) as X509Certificate }
                val pem = File(dir, "$n.key").readText().lines().filter { !it.startsWith("-----") }.joinToString("")
                val key = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(Base64.getMimeDecoder().decode(pem)))
                val password = CharArray(0)
                val store = KeyStore.getInstance("PKCS12").apply { load(null, null); setKeyEntry(n, key, password, arrayOf(leaf, ca)) }
                val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(store, password) }
                val server = SSLContext.getInstance("TLS").apply { init(kmf.keyManagers, null, SecureRandom()) }
                leaves[n] = server to "sha256/" + File(dir, "$n.pin").readText().trim()
            }
        }

        @AfterClass @JvmStatic fun cleanup() {
            dir.deleteRecursively()
        }
    }

    /** A loopback server (TLS or plain) that counts connections and application bytes and answers [response]. */
    internal class CountingServer(tls: SSLContext?, private val response: String = OK) : AutoCloseable {
        private val socket: ServerSocket = tls?.serverSocketFactory?.createServerSocket(0, 50, InetAddress.getLoopbackAddress())
            ?: ServerSocket(0, 50, InetAddress.getLoopbackAddress())
        val port get() = socket.localPort
        val connections = AtomicInteger()
        val bytes = AtomicInteger()
        val text = StringBuffer()

        init {
            thread(isDaemon = true) {
                while (!socket.isClosed) {
                    val s = try { socket.accept() } catch (e: IOException) { break }
                    thread(isDaemon = true) { serve(s) }
                }
            }
        }

        private fun serve(s: Socket) = s.use {
            try {
                (s as? SSLSocket)?.startHandshake()
                connections.incrementAndGet()
                val input = s.getInputStream()
                val seen = ByteArrayOutputStream()
                val buf = ByteArray(4096)
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) return
                    bytes.addAndGet(n)
                    seen.write(buf, 0, n)
                    val head = seen.toString(Charsets.ISO_8859_1.name())
                    text.append(String(buf, 0, n, Charsets.ISO_8859_1))
                    val end = head.indexOf("\r\n\r\n")
                    if (end < 0) continue
                    val length = Regex("(?i)content-length:\\s*(\\d+)").find(head.substring(0, end))?.groupValues?.get(1)?.toInt() ?: 0
                    if (head.length - end - 4 < length) continue
                    s.getOutputStream().apply { write(response.toByteArray(Charsets.ISO_8859_1)); flush() }
                    return
                }
            } catch (e: IOException) {
                // The client closed the connection (refused pin): the counters already say what arrived.
            }
        }

        override fun close() = socket.close()

        companion object {
            const val OK = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nok"
        }
    }

    private val beforeExpiration = Clock.fixed(LocalDateTime.of(2027, 3, 30, 12, 0).atZone(ZoneId.of("America/Sao_Paulo")).toInstant(),
        ZoneId.of("America/Sao_Paulo"))
    private val afterExpiration = Clock.fixed(LocalDateTime.of(2027, 3, 31, 0, 0, 1).atZone(ZoneId.of("America/Sao_Paulo")).toInstant(),
        ZoneId.of("America/Sao_Paulo"))

    private fun section(includeSubdomains: Boolean = false, pins: String = "\"${leaves["a"]!!.second}\"",
        backups: String = "\"${leaves["b"]!!.second}\"", extra: String = "") =
        """{"version":"1","expiration":"2027-03-31","domains":[{"host":"lab-pin.test","includeSubdomains":$includeSubdomains,
            |"pins":[$pins],"backupPins":[$backups]$extra}]}""".trimMargin()

    private fun builder() = OkHttpClient.Builder()
        .sslSocketFactory(clientTls.socketFactory, trust)
        .dns(object : Dns { override fun lookup(hostname: String) = listOf(InetAddress.getLoopbackAddress()) })
        .retryOnConnectionFailure(false).callTimeout(10, TimeUnit.SECONDS)

    private fun pinned(json: String = section(), clock: Clock = beforeExpiration) =
        SentomaruNetworkPins.fromProfileSection(json).applyTo(builder(), clock).build()

    /** A POST with a token and a body: if any of it leaves, the server's byte counter sees it. */
    private fun post(client: OkHttpClient, url: String): String = client.newCall(Request.Builder().url(url)
        .header("Authorization", "Bearer user-token").post("{\"order\":1}".toRequestBody()).build()).execute().use {
        assertEquals(200, it.code)
        it.body!!.string()
    }

    private fun waitFor(condition: () -> Boolean) {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2)
        while (!condition() && System.nanoTime() < deadline) Thread.sleep(10)
    }

    @Test fun theLeafKeyInPinsIsAcceptedAndTheRequestAnswered(): Unit = CountingServer(leaves["a"]!!.first).use { server ->
        assertEquals("ok", post(pinned(), "https://lab-pin.test:${server.port}/v1/ping"))
        assertTrue(server.text.contains("Bearer user-token"))
    }

    @Test fun theBackupKeyIsAccepted(): Unit = CountingServer(leaves["b"]!!.first).use { server ->
        assertEquals("ok", post(pinned(), "https://lab-pin.test:${server.port}/v1/ping"))
    }

    @Test fun aValidChainForAKeyNotPinnedIsRefusedWithZeroRequestBytes(): Unit = CountingServer(leaves["x"]!!.first).use { server ->
        assertThrows(SSLPeerUnverifiedException::class.java) { post(pinned(), "https://lab-pin.test:${server.port}/v1/ping") }
        waitFor { server.connections.get() == 1 }
        assertEquals("the handshake reached the server", 1, server.connections.get())
        Thread.sleep(100)
        assertEquals("no byte of the request (line, headers, body) may reach the peer", 0, server.bytes.get())
    }

    /** Negative control: the same client without the pins accepts `x`, so the refusal above is the pin, not the trust. */
    @Test fun withoutThePinsTheSameTrustAcceptsTheUnpinnedKey(): Unit = CountingServer(leaves["x"]!!.first).use { server ->
        assertEquals("ok", post(builder().build(), "https://lab-pin.test:${server.port}/v1/ping"))
        assertTrue(server.text.contains("Bearer user-token"))
    }

    @Test fun includeSubdomainsPinsASubdomain(): Unit = CountingServer(leaves["x"]!!.first).use { server ->
        val client = pinned(section(includeSubdomains = true))
        assertThrows(SSLPeerUnverifiedException::class.java) { post(client, "https://api.lab-pin.test:${server.port}/") }
        // Without includeSubdomains the subdomain is outside the section.
        assertEquals("ok", post(pinned(), "https://api.lab-pin.test:${server.port}/"))
    }

    @Test fun aHostOutsideTheSectionPassesWithAnyTrustedKey(): Unit = CountingServer(leaves["x"]!!.first).use { server ->
        assertEquals("ok", post(pinned(), "https://other.test:${server.port}/v1/ping"))
    }

    @Test fun httpToAPinnedHostIsRefusedBeforeConnecting(): Unit = CountingServer(null).use { server ->
        val e = assertThrows(SentomaruPinningRefusedException::class.java) { post(pinned(), "http://lab-pin.test:${server.port}/") }
        assertEquals("cleartext", e.reason)
        Thread.sleep(100)
        assertEquals(0, server.connections.get())
    }

    @Test fun aRedirectToHttpOnAPinnedHostIsRefusedBeforeAnyByteIsWritten(): Unit = CountingServer(null).use { plain ->
        val redirect = "HTTP/1.1 302 Found\r\nLocation: http://lab-pin.test:${plain.port}/next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        CountingServer(leaves["a"]!!.first, redirect).use { server ->
            val e = assertThrows(SentomaruPinningRefusedException::class.java) { post(pinned(), "https://lab-pin.test:${server.port}/") }
            assertEquals("cleartext", e.reason)
            Thread.sleep(100)
            assertEquals(0, plain.bytes.get())
        }
    }

    @Test fun aPinnedHostWithATrailingDotIsRefused(): Unit = CountingServer(leaves["x"]!!.first).use { server ->
        val e = assertThrows(IOException::class.java) { post(pinned(), "https://lab-pin.test.:${server.port}/") }
        assertTrue("refused by the guard or by the pinner, never sent: $e",
            e is SentomaruPinningRefusedException || e is SSLPeerUnverifiedException)
        Thread.sleep(100)
        assertEquals(0, server.bytes.get())
    }

    @Test fun afterTheExpirationThePinnedHostFallsBackToTheTrustButHttpStaysRefused(): Unit = CountingServer(leaves["x"]!!.first).use { server ->
        val client = pinned(clock = afterExpiration)
        assertEquals("ok", post(client, "https://lab-pin.test:${server.port}/v1/ping"))
        CountingServer(null).use { plain ->
            assertThrows(SentomaruPinningRefusedException::class.java) { post(client, "http://lab-pin.test:${plain.port}/") }
        }
    }

    @Test fun theExpirationIsMidnightInTheClockZone() {
        val pins = SentomaruNetworkPins.fromProfileSection(section())
        assertTrue(pins.isActive(beforeExpiration))
        assertTrue(pins.isActive(Clock.fixed(LocalDateTime.of(2027, 3, 31, 0, 0).atZone(ZoneId.of("America/Sao_Paulo")).toInstant(),
            ZoneId.of("America/Sao_Paulo"))))
        assertFalse(pins.isActive(afterExpiration))
    }

    @Test fun aMalformedSectionIsRefusedWithTheFieldPathOnly() {
        fun path(json: String) = assertThrows(IllegalArgumentException::class.java) { SentomaruNetworkPins.fromProfileSection(json) }.message
        val a = "\"${leaves["a"]!!.second}\""
        assertEquals("network-pinning.domains.backupPins", path(section(backups = "")))
        assertEquals("network-pinning.domains.backupPins", path(section(backups = a)))
        assertEquals("network-pinning.domains.pins", path(section(pins = "\"sha256/not-a-pin\"")))
        assertEquals("network-pinning.domains.extra", path(section(extra = ",\"extra\":1")))
        assertEquals("network-pinning.version", path(section().replace("\"version\":\"1\"", "\"version\":\"2\"")))
        assertEquals("network-pinning.expiration", path(section().replace("2027-03-31", "2027-02-30")))
        assertEquals("network-pinning.domains.host", path(section().replace("lab-pin.test", "*.lab-pin.test")))
        assertEquals("network-pinning", path("not json"))
    }
}

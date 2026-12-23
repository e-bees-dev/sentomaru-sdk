package br.com.ebees.sentomaru.hybrid

import okhttp3.CertificatePinner
import okhttp3.Interceptor
import okhttp3.OkHttpClient
import okhttp3.Response
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.time.Clock
import java.time.Instant
import java.time.LocalDate
import java.time.format.DateTimeParseException
import java.util.Base64

/**
 * G14: the `network-pinning` v1 section of the `protect` profile (the same section the CLI turns into a
 * `network_security_config`) applied to an OkHttp client built in code. Shared by the Android layers through
 * sdk/hybrid-core (#754): React Native's networking module (its `SentomaruPinnedOkHttpClientFactory`), a Capacitor or
 * Cordova plugin's own OkHttp client, the OkHttp engine of a KMP app (Ktor `OkHttp { preconfigured = ... }`), or any
 * other [OkHttpClient.Builder] of the app. It does not reach a WebView or JavaScript `fetch` by itself: on Android,
 * [SentomaruWebViewPins] uses it for the `GET` and `HEAD` requests a WebView hands to `shouldInterceptRequest`.
 *
 * What [applyTo] adds to the builder:
 * - while the pin-set is active (`now` before or at midnight, in the device's time zone, of the expiration date), an
 *   OkHttp [CertificatePinner] with `pins` and `backupPins` of each host (`**.host` too with `includeSubdomains`). OkHttp
 *   checks it after the TLS handshake and before the request is written, against the chain the trust manager validated
 *   (any certificate of it, as the Android platform does); a mismatch is OkHttp's `SSLPeerUnverifiedException`;
 * - always, also after the expiration (as the Android `domain-config` with `cleartextTrafficPermitted="false"`), an
 *   interceptor that refuses `http` to a pinned host and a pinned host written with a trailing dot (which the pinner
 *   would not match), as an application interceptor (before connecting) and as a network interceptor (redirect hops:
 *   after the TCP connect, before any byte is written). The refusal is [SentomaruPinningRefusedException].
 *
 * After the expiration the client goes back to the trust of the builder (fail open by design, as Android and the
 * Flutter line). The expiration is read when [applyTo] runs: a client built before it keeps pinning until rebuilt (the
 * Android platform also reads its pin-set once per process). The builder's own `certificatePinner` is replaced.
 */
class SentomaruNetworkPins private constructor(
    val expiration: String,
    private val expiresAt: LocalDate,
    val domains: List<Domain>,
) {
    class Domain internal constructor(val host: String, val includeSubdomains: Boolean, val pins: List<String>, val backupPins: List<String>)

    /** True while the pin-set is checked: `now <= expiration`, at midnight in the zone of [clock]. */
    fun isActive(clock: Clock = Clock.systemDefaultZone()): Boolean {
        val deadline: Instant = expiresAt.atStartOfDay(clock.zone).toInstant()
        return !clock.instant().isAfter(deadline)
    }

    /** The entry governing [host] (exact first, else the longest `includeSubdomains` parent), or null. */
    fun domainFor(host: String): Domain? {
        val h = host.lowercase().removeSuffix(".")
        var best: Domain? = null
        for (d in domains) {
            if (d.host == h) return d
            if (d.includeSubdomains && h.endsWith(".${d.host}") && (best == null || d.host.length > best.host.length)) best = d
        }
        return best
    }

    @JvmOverloads
    fun applyTo(builder: OkHttpClient.Builder, clock: Clock = Clock.systemDefaultZone()): OkHttpClient.Builder {
        if (isActive(clock)) {
            val pinner = CertificatePinner.Builder()
            for (d in domains) {
                val all = (d.pins + d.backupPins).toTypedArray()
                pinner.add(d.host, *all)
                if (d.includeSubdomains) pinner.add("**.${d.host}", *all)
            }
            builder.certificatePinner(pinner.build())
        }
        val guard = CleartextGuard(this)
        builder.addInterceptor(guard)
        builder.addNetworkInterceptor(guard)
        return builder
    }

    private class CleartextGuard(private val pins: SentomaruNetworkPins) : Interceptor {
        override fun intercept(chain: Interceptor.Chain): Response {
            val url = chain.request().url
            if (pins.domainFor(url.host) != null) {
                if (!url.isHttps) throw SentomaruPinningRefusedException("cleartext", "http to a pinned host was refused; nothing was sent.")
                if (url.host.endsWith(".")) {
                    throw SentomaruPinningRefusedException("trailing_dot", "A pinned host with a trailing dot was refused; nothing was sent.")
                }
            }
            return chain.proceed(chain.request())
        }
    }

    companion object {
        private val HOST = Regex("^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$")
        private val PIN = Regex("^sha256/[A-Za-z0-9+/]{43}=$")
        private val DATE = Regex("^[0-9]{4}-[0-9]{2}-[0-9]{2}$")

        /**
         * Parses the section as JSON text, with the structure rules of the CLI and of the Flutter `SentomaruPins`. A
         * malformed section is an [IllegalArgumentException] whose message is the field path, never a value. A past
         * expiration is accepted: on the device it only leaves the pin-set inactive.
         */
        @JvmStatic
        fun fromProfileSection(json: String): SentomaruNetworkPins {
            val root = try {
                JSONObject(json)
            } catch (e: org.json.JSONException) {
                throw IllegalArgumentException("network-pinning")
            }
            val s = closed(root, setOf("version", "expiration", "domains"), "network-pinning")
            if (s.opt("version") != "1") throw IllegalArgumentException("network-pinning.version")
            val expiration = s.opt("expiration") as? String ?: throw IllegalArgumentException("network-pinning.expiration")
            val expiresAt = parseDate(expiration) ?: throw IllegalArgumentException("network-pinning.expiration")
            val raw = s.opt("domains") as? JSONArray
            if (raw == null || raw.length() == 0 || raw.length() > 16) throw IllegalArgumentException("network-pinning.domains")
            val domains = ArrayList<Domain>()
            for (i in 0 until raw.length()) {
                val d = closed(raw.opt(i), setOf("host", "includeSubdomains", "pins", "backupPins"), "network-pinning.domains")
                val host = d.opt("host") as? String
                if (host == null || host.length > 253 || !HOST.matches(host)) throw IllegalArgumentException("network-pinning.domains.host")
                val include = d.opt("includeSubdomains") as? Boolean ?: throw IllegalArgumentException("network-pinning.domains.includeSubdomains")
                val pins = pinList(d.opt("pins"), "network-pinning.domains.pins")
                val backups = pinList(d.opt("backupPins"), "network-pinning.domains.backupPins")
                if (pins.size + backups.size > 16) throw IllegalArgumentException("network-pinning.domains.pins")
                if (backups.any { it in pins }) throw IllegalArgumentException("network-pinning.domains.backupPins")
                domains += Domain(host, include, pins, backups)
            }
            if (domains.map { it.host }.toSet().size != domains.size) throw IllegalArgumentException("network-pinning.domains")
            return SentomaruNetworkPins(expiration, expiresAt, domains.toList())
        }

        private val FIELD = Regex("^[A-Za-z0-9_-]{1,64}$")

        private fun closed(raw: Any?, fields: Set<String>, path: String): JSONObject {
            if (raw !is JSONObject) throw IllegalArgumentException(path)
            val unknown = raw.keys().asSequence().filter { it !in fields }.sorted().toList()
            if (unknown.isNotEmpty()) {
                throw IllegalArgumentException("$path.${if (FIELD.matches(unknown.first())) unknown.first() else "unknown-field"}")
            }
            for (f in fields) if (!raw.has(f)) throw IllegalArgumentException("$path.$f")
            return raw
        }

        private fun pinList(raw: Any?, path: String): List<String> {
            if (raw !is JSONArray || raw.length() == 0) throw IllegalArgumentException(path)
            val out = ArrayList<String>()
            for (i in 0 until raw.length()) {
                val p = raw.opt(i) as? String
                if (p == null || !PIN.matches(p) || p in out || !canonical(p)) throw IllegalArgumentException(path)
                out += p
            }
            return out
        }

        /** Strict base64: 32 bytes whose re-encoding is the same text. */
        private fun canonical(pin: String): Boolean {
            val b64 = pin.removePrefix("sha256/")
            return try {
                val bytes = Base64.getDecoder().decode(b64)
                bytes.size == 32 && Base64.getEncoder().encodeToString(bytes) == b64
            } catch (e: IllegalArgumentException) {
                false
            }
        }

        private fun parseDate(text: String): LocalDate? {
            if (!DATE.matches(text)) return null
            return try {
                LocalDate.parse(text)
            } catch (e: DateTimeParseException) {
                null
            }
        }
    }
}

/** A request refused by [SentomaruNetworkPins] before any byte of it was written. [reason]: `cleartext`, `trailing_dot`. */
class SentomaruPinningRefusedException(val reason: String, message: String) : IOException(message)

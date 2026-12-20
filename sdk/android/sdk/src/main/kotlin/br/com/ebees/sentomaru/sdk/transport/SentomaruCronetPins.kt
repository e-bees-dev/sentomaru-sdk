package br.com.ebees.sentomaru.sdk.transport

import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeParseException
import java.util.Base64
import java.util.Collections
import java.util.Date

/**
 * G14 (#754, Cronet): the `network-pinning` v1 section of the `protect` profile (the same JSON the React Native
 * `SentomaruNetworkPins` takes) as the arguments of Cronet's `CronetEngine.Builder.addPublicKeyPins(host, pinsSha256,
 * includeSubdomains, expirationDate)`. The SDK does not depend on Cronet (no new dependency): the app, which already has
 * Cronet, passes its own builder's method:
 * ```kotlin
 * val pins = SentomaruCronetPins.fromProfileSection(networkPinningSectionJson)
 * val builder = CronetEngine.Builder(context).enablePublicKeyPinningBypassForLocalTrustAnchors(false)
 * pins.forEachPin { host, sha256, includeSubdomains, expiration -> builder.addPublicKeyPins(host, sha256, includeSubdomains, expiration) }
 * ```
 * Each domain gives one call with the 32-byte SHA-256 of `pins` and `backupPins` (decoded from `sha256/<base64>`) and,
 * for `includeSubdomains`, the flag itself (Cronet applies it to every subdomain). `expirationDate` is midnight, in [zone]
 * (the device zone by default, as the React Native Android line), at the start of the `expiration` day; a pin-set already
 * past it gives no call at all (fail open by design, as Android, Flutter and React Native).
 *
 * What Cronet does with the call is Cronet's, and nothing here proves it: Cronet bypasses pins for a chain ending in a
 * locally installed trust anchor unless `enablePublicKeyPinningBypassForLocalTrustAnchors(false)`; it does not refuse
 * `http` or a trailing dot (no equivalent of the React Native cleartext guard here); and the expiration is read when
 * the engine is built.
 */
class SentomaruCronetPins private constructor(
    val expiration: String,
    private val expiresAt: LocalDate,
    val domains: List<Domain>,
) {
    class Domain internal constructor(val host: String, val includeSubdomains: Boolean, val pins: List<String>, val backupPins: List<String>) {
        /** `pins` then `backupPins`, each the 32 bytes of its SHA-256 (a fresh set per call: Cronet keeps what it is given). */
        fun sha256(): Set<ByteArray> {
            val out = LinkedHashSet<ByteArray>()
            for (p in pins + backupPins) out += Base64.getDecoder().decode(p.removePrefix("sha256/"))
            return Collections.unmodifiableSet(out)
        }
    }

    /** Midnight at the start of the expiration day in [zone]; pins are active while `now` is not after it. */
    fun expirationDate(zone: ZoneId = ZoneId.systemDefault()): Date = Date.from(expiresAt.atStartOfDay(zone).toInstant())

    fun isActive(now: Instant = Instant.now(), zone: ZoneId = ZoneId.systemDefault()): Boolean = !now.isAfter(expiresAt.atStartOfDay(zone).toInstant())

    /** Calls [add] once per domain with the arguments of `addPublicKeyPins`, or never when the pin-set has expired. */
    @JvmOverloads
    fun forEachPin(now: Instant = Instant.now(), zone: ZoneId = ZoneId.systemDefault(), add: PinAdder) {
        if (!isActive(now, zone)) return
        val date = expirationDate(zone)
        for (d in domains) add.add(d.host, d.sha256(), d.includeSubdomains, date)
    }

    /** The shape of `CronetEngine.Builder.addPublicKeyPins`, without depending on Cronet. */
    fun interface PinAdder {
        fun add(host: String, pinsSha256: Set<ByteArray>, includeSubdomains: Boolean, expirationDate: Date)
    }

    companion object {
        private val HOST = Regex("^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$")
        private val PIN = Regex("^sha256/[A-Za-z0-9+/]{43}=$")
        private val DATE = Regex("^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
        private val FIELD = Regex("^[A-Za-z0-9_-]{1,64}$")

        /**
         * Parses the section as JSON text with the rules (and the field paths) of the React Native
         * `SentomaruNetworkPins.fromProfileSection`: a malformed section is an [IllegalArgumentException] whose message is
         * the field path, never a value; text that is not a JSON object is `network-pinning`.
         */
        @JvmStatic
        fun fromProfileSection(json: String): SentomaruCronetPins {
            val root = try {
                SectionJson(json).document()
            } catch (e: IllegalStateException) {
                throw IllegalArgumentException("network-pinning")
            }
            val s = closed(root, setOf("version", "expiration", "domains"), "network-pinning")
            if (s["version"] != "1") throw IllegalArgumentException("network-pinning.version")
            val expiration = s["expiration"] as? String ?: throw IllegalArgumentException("network-pinning.expiration")
            val expiresAt = parseDate(expiration) ?: throw IllegalArgumentException("network-pinning.expiration")
            val raw = s["domains"] as? List<*>
            if (raw == null || raw.isEmpty() || raw.size > 16) throw IllegalArgumentException("network-pinning.domains")
            val domains = ArrayList<Domain>()
            for (item in raw) {
                val d = closed(item, setOf("host", "includeSubdomains", "pins", "backupPins"), "network-pinning.domains")
                val host = d["host"] as? String
                if (host == null || host.length > 253 || !HOST.matches(host)) throw IllegalArgumentException("network-pinning.domains.host")
                val include = d["includeSubdomains"] as? Boolean ?: throw IllegalArgumentException("network-pinning.domains.includeSubdomains")
                val pins = pinList(d["pins"], "network-pinning.domains.pins")
                val backups = pinList(d["backupPins"], "network-pinning.domains.backupPins")
                if (pins.size + backups.size > 16) throw IllegalArgumentException("network-pinning.domains.pins")
                if (backups.any { it in pins }) throw IllegalArgumentException("network-pinning.domains.backupPins")
                domains += Domain(host, include, pins, backups)
            }
            if (domains.map { it.host }.toSet().size != domains.size) throw IllegalArgumentException("network-pinning.domains")
            return SentomaruCronetPins(expiration, expiresAt, domains.toList())
        }

        private fun closed(raw: Any?, fields: Set<String>, path: String): Map<*, *> {
            if (raw !is Map<*, *>) throw IllegalArgumentException(path)
            val unknown = raw.keys.map { it as String }.filter { it !in fields }.sorted()
            if (unknown.isNotEmpty()) throw IllegalArgumentException("$path.${if (FIELD.matches(unknown.first())) unknown.first() else "unknown-field"}")
            for (f in fields) if (!raw.containsKey(f)) throw IllegalArgumentException("$path.$f")
            return raw
        }

        private fun pinList(raw: Any?, path: String): List<String> {
            if (raw !is List<*> || raw.isEmpty()) throw IllegalArgumentException(path)
            val out = ArrayList<String>()
            for (item in raw) {
                val p = item as? String
                if (p == null || !PIN.matches(p) || p in out || !canonical(p)) throw IllegalArgumentException(path)
                out += p
            }
            return out
        }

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

/**
 * A strict JSON reader for the one section above (objects, arrays, strings, `true`/`false`/`null`, numbers), so the
 * SDK needs no JSON library on the JVM test classpath (`org.json` is an Android stub there). Objects become maps (a
 * repeated key: the last wins, as `org.json`), arrays lists, numbers [Double]. Any syntax error, trailing text or a
 * nesting deeper than 16 is [IllegalStateException].
 */
internal class SectionJson(private val s: String) {
    private var i = 0

    fun document(): Any? {
        val v = value(0)
        ws()
        check(i == s.length) { "trailing" }
        return v
    }

    private fun ws() {
        while (i < s.length && s[i] in " \t\r\n") i++
    }

    private fun value(depth: Int): Any? {
        check(depth <= 16) { "depth" }
        ws()
        check(i < s.length) { "end" }
        return when (s[i]) {
            '{' -> obj(depth)
            '[' -> arr(depth)
            '"' -> str()
            't' -> word("true", true)
            'f' -> word("false", false)
            'n' -> word("null", null)
            else -> num()
        }
    }

    private fun word(w: String, v: Any?): Any? {
        check(s.startsWith(w, i)) { "word" }
        i += w.length
        return v
    }

    private fun obj(depth: Int): Map<String, Any?> {
        i++
        val out = LinkedHashMap<String, Any?>()
        ws()
        if (i < s.length && s[i] == '}') { i++; return out }
        while (true) {
            ws()
            check(i < s.length && s[i] == '"') { "key" }
            val k = str()
            ws()
            check(i < s.length && s[i] == ':') { "colon" }
            i++
            out[k] = value(depth + 1)
            ws()
            check(i < s.length) { "end" }
            when (s[i++]) {
                ',' -> continue
                '}' -> return out
                else -> error("object")
            }
        }
    }

    private fun arr(depth: Int): List<Any?> {
        i++
        val out = ArrayList<Any?>()
        ws()
        if (i < s.length && s[i] == ']') { i++; return out }
        while (true) {
            out += value(depth + 1)
            ws()
            check(i < s.length) { "end" }
            when (s[i++]) {
                ',' -> continue
                ']' -> return out
                else -> error("array")
            }
        }
    }

    private fun str(): String {
        i++
        val sb = StringBuilder()
        while (true) {
            check(i < s.length) { "string" }
            val c = s[i++]
            when {
                c == '"' -> return sb.toString()
                c == '\\' -> {
                    check(i < s.length) { "escape" }
                    when (val e = s[i++]) {
                        '"', '\\', '/' -> sb.append(e)
                        'b' -> sb.append('\b')
                        'f' -> sb.append('\u000C')
                        'n' -> sb.append('\n')
                        'r' -> sb.append('\r')
                        't' -> sb.append('\t')
                        'u' -> {
                            check(i + 4 <= s.length) { "unicode" }
                            sb.append(s.substring(i, i + 4).toIntOrNull(16)?.toChar() ?: error("unicode"))
                            i += 4
                        }
                        else -> error("escape")
                    }
                }
                c < ' ' -> error("control")
                else -> sb.append(c)
            }
        }
    }

    private fun num(): Double {
        val start = i
        while (i < s.length && s[i] in "-+.eE0123456789") i++
        val text = s.substring(start, i)
        check(Regex("^-?(0|[1-9][0-9]*)(\\.[0-9]+)?([eE][-+]?[0-9]+)?$").matches(text)) { "number" }
        return text.toDouble()
    }
}

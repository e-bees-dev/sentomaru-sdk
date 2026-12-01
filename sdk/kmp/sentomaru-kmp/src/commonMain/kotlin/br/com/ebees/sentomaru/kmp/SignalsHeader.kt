package br.com.ebees.sentomaru.kmp

/**
 * The value of the `x-sentomaru-signals` header, in the wire format the server validates (signals-observation-schema-v1): the same text as
 * SignalsSnapshot.headerValue (iOS) and buildSignalsHeader (Cordova/Capacitor). The Android encoder differs in form (it does not sort `detail` keys nor
 * normalize instants, and writes `\n`, `\r`, `\t` as short escapes); there is no shared Android vector yet. Members in a fixed order, detail
 * keys sorted ordinally, printable ASCII only (anything else, control characters included, escaped as `\uXXXX`, as the iOS encoder does), instants in UTC ISO-8601 with milliseconds, `state` in capitals,
 * the observation's `data` named `detail`. Longer than [MAX_LENGTH] is `InvalidRequest:HEADER_VALUE`, never cut. Pure Kotlin: no change to the
 * native SDKs. The header only counts when it goes into `optional` of the signature ([signWithSignals] does that).
 */
object SignalsHeader {
    const val NAME = "x-sentomaru-signals"
    const val MAX_LENGTH = 4096

    /** contracts/sdk/signals-catalog-v1.json "version" (a host test keeps them equal). */
    const val CATALOG_VERSION = "1.21.0"

    private val STATES = setOf("detected", "not_detected", "unknown", "unsupported", "error", "stale")
    private val INSTANT = Regex("""^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?Z$""")

    fun encode(snapshot: SignalsSnapshot): String {
        val sb = StringBuilder()
        sb.append("{\"catalogVersion\":").append(quote(CATALOG_VERSION))
        sb.append(",\"collectedAt\":").append(quote(instant(snapshot.collectedAt)))
        sb.append(",\"durationMs\":").append(maxOf(0L, snapshot.durationMs)).append(",\"observations\":[")
        snapshot.observations.forEachIndexed { i, o ->
            if (o.state !in STATES) throw SentomaruException("ChannelError")
            if (i > 0) sb.append(',')
            sb.append("{\"capabilityId\":").append(quote(o.capabilityId))
            sb.append(",\"version\":").append(quote(o.version))
            sb.append(",\"state\":").append(quote(o.state.uppercase()))
            sb.append(",\"source\":").append(quote(o.source))
            sb.append(",\"observedAt\":").append(quote(instant(o.observedAt)))
            sb.append(",\"detail\":{")
            o.data.keys.sorted().forEachIndexed { j, k ->
                if (j > 0) sb.append(',')
                sb.append(quote(k)).append(':').append(quote(o.data.getValue(k)))
            }
            sb.append("}}")
        }
        sb.append("]}")
        if (sb.length > MAX_LENGTH) throw SentomaruException("InvalidRequest:HEADER_VALUE")
        return sb.toString()
    }

    // Kotlin's String.sorted order on keys is UTF-16 code unit order, as the native ordinal comparison.
    private fun quote(text: String): String {
        val out = StringBuilder("\"")
        for (c in text) {
            val code = c.code
            when {
                code == 0x22 -> out.append("\\\"")
                code == 0x5c -> out.append("\\\\")
                code in 0x20..0x7e -> out.append(c)
                else -> out.append("\\u").append(code.toString(16).padStart(4, '0'))
            }
        }
        return out.append('"').toString()
    }

    /** UTC instant with exactly three fraction digits (truncated, as `Instant` formatting does). Any other shape is `ChannelError`. */
    private fun instant(text: String): String {
        val m = INSTANT.matchEntire(text) ?: throw SentomaruException("ChannelError")
        val frac = (m.groupValues[2] + "000").substring(0, 3)
        return m.groupValues[1] + "." + frac + "Z"
    }
}

/**
 * Collects a snapshot, signs the request with `x-sentomaru-signals` among the optional headers (that is what covers it by the signature) and
 * returns the signed headers plus the header itself, to be sent unchanged. The caller may not bring its own `x-sentomaru-signals`
 * (`InvalidRequest:HEADER_NAME`). Client-observed and evadable signals, never a verdict.
 */
suspend fun SentomaruClient.signWithSignals(
    method: String,
    targetUri: String,
    operation: String,
    body: ByteArray? = null,
    optionalHeaders: Map<String, String> = emptyMap(),
    rasp: Boolean = false,
    expectedSignerDigests: List<String>? = null,
): SignedMessage {
    if (optionalHeaders.keys.any { it.equals(SignalsHeader.NAME, ignoreCase = true) }) throw SentomaruException("InvalidRequest:HEADER_NAME")
    val header = SignalsHeader.encode(collectSignalsSnapshot(rasp, expectedSignerDigests))
    val signed = sign(method, targetUri, operation, body, optionalHeaders + (SignalsHeader.NAME to header))
    return SignedMessage(signed.headers + (SignalsHeader.NAME to header))
}

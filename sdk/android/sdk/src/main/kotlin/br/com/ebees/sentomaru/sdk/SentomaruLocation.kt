package br.com.ebees.sentomaru.sdk

import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.location.Location
import android.location.LocationManager
import android.os.SystemClock
import java.math.BigDecimal
import java.math.RoundingMode
import java.util.Locale

/** One position, as the operating system gave it. Held in memory only; the SDK never stores or logs it. */
class SentomaruLocationFix(val latitude: Double, val longitude: Double, val accuracyMeters: Double? = null)

/** Where the position comes from. Return `null` when there is none (no permission, no recent fix). Must not block. */
fun interface SentomaruLocationSource {
    fun lastKnown(): SentomaruLocationFix?
}

/**
 * Geo rule (the geo condition of the Sentomaru policy contract), opt-in and OFF by default: with a non-null
 * [SentomaruConfig.locationSharing] the SDK adds the `x-sentomaru-location` header to the signed operations of that
 * client. The header is a declaration of the app: it is NOT part of the RFC 9421 signature (the server's closed list of
 * covered components does not include it yet), and it never proves where the user is. A simulated location is not
 * detected by the server.
 *
 * The SDK never asks for the location permission and never declares it in its manifest: the app decides, explains it
 * to the user and asks. [operations] limits the header to the named operations (null = every signed operation).
 */
class SentomaruLocationSharing @JvmOverloads constructor(val source: SentomaruLocationSource, val operations: Set<String>? = null) {
    internal fun appliesTo(operation: String): Boolean = operations?.contains(operation) ?: true

    /** The header value for [operation], or null (the header is then left out). Never throws. */
    internal fun headerFor(operation: String): String? {
        if (!appliesTo(operation)) return null
        val fix = try { source.lastKnown() } catch (_: Exception) { null } ?: return null
        return SentomaruLocationHeader.encode(fix)
    }

    companion object {
        /** A fix older than this is not sent. */
        const val DEFAULT_MAX_AGE_MILLIS: Long = 15 * 60 * 1000L

        /**
         * The system position (`LocationManager.getLastKnownLocation`: no active request, no battery cost, no updates).
         * Only while the app already holds ACCESS_COARSE_LOCATION or ACCESS_FINE_LOCATION, checked on every call (a
         * permission revoked later stops the header at once). The approximate location is enough and is what the
         * user gets when they grant only "approximate".
         */
        @JvmStatic @JvmOverloads
        fun fromContext(context: Context, operations: Set<String>? = null, maxAgeMillis: Long = DEFAULT_MAX_AGE_MILLIS):
            SentomaruLocationSharing {
            val app = context.applicationContext
            return SentomaruLocationSharing(permissionGated({ hasLocationPermission(app) }, SystemLastKnown(app, maxAgeMillis)), operations)
        }

        /** Source that answers only while [granted] is true; asked on every call, nothing cached. */
        @JvmStatic
        fun permissionGated(granted: () -> Boolean, inner: SentomaruLocationSource): SentomaruLocationSource =
            SentomaruLocationSource { if (granted()) inner.lastKnown() else null }

        private fun hasLocationPermission(context: Context): Boolean =
            context.checkSelfPermission("android.permission.ACCESS_COARSE_LOCATION") == PackageManager.PERMISSION_GRANTED ||
                context.checkSelfPermission("android.permission.ACCESS_FINE_LOCATION") == PackageManager.PERMISSION_GRANTED
    }
}

/** The `x-sentomaru-location` header value: `{"latitude":-23.55,"longitude":-46.63,"accuracyMeters":25}`, at most 128 bytes. */
internal object SentomaruLocationHeader {
    const val NAME = "x-sentomaru-location"
    const val MAX_BYTES = 128
    private const val MAX_ACCURACY_METERS = 100_000.0

    /** Null when the fix is outside the contract's ranges or the value would not fit: the header is then left out. */
    fun encode(fix: SentomaruLocationFix): String? {
        val lat = fix.latitude
        val lon = fix.longitude
        if (!lat.isFinite() || !lon.isFinite() || lat < -90.0 || lat > 90.0 || lon < -180.0 || lon > 180.0) return null
        val accuracy = fix.accuracyMeters?.let {
            if (!it.isFinite() || it < 0.0 || it > MAX_ACCURACY_METERS) return null
            Math.ceil(it).toLong()
        }
        val json = buildString {
            append("{\"latitude\":").append(degrees(lat)).append(",\"longitude\":").append(degrees(lon))
            if (accuracy != null) append(",\"accuracyMeters\":").append(accuracy)
            append('}')
        }
        return if (json.toByteArray(Charsets.UTF_8).size <= MAX_BYTES) json else null
    }

    /** Five decimals (about 1 m), plain notation, `.` separator in every locale. */
    private fun degrees(value: Double): String =
        BigDecimal(value).setScale(5, RoundingMode.HALF_EVEN).stripTrailingZeros().toPlainString().let {
            if (it == "-0") "0" else it
        }
}

private class SystemLastKnown(private val context: Context, private val maxAgeMillis: Long) : SentomaruLocationSource {
    @SuppressLint("MissingPermission") // gated by permissionGated in SentomaruLocationSharing.fromContext
    override fun lastKnown(): SentomaruLocationFix? {
        val manager = context.getSystemService(Context.LOCATION_SERVICE) as? LocationManager ?: return null
        val nowNanos = SystemClock.elapsedRealtimeNanos()
        var best: Location? = null
        for (provider in listOf(LocationManager.NETWORK_PROVIDER, LocationManager.PASSIVE_PROVIDER, LocationManager.GPS_PROVIDER)) {
            val candidate = try { manager.getLastKnownLocation(provider) } catch (_: Exception) { null } ?: continue
            if ((nowNanos - candidate.elapsedRealtimeNanos) / 1_000_000L > maxAgeMillis) continue
            if (best == null || candidate.elapsedRealtimeNanos > best.elapsedRealtimeNanos) best = candidate
        }
        val fix = best ?: return null
        return SentomaruLocationFix(fix.latitude, fix.longitude, if (fix.hasAccuracy()) fix.accuracy.toDouble() else null)
    }
}

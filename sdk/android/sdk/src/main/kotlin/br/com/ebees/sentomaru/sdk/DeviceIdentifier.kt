package br.com.ebees.sentomaru.sdk

/**
 * G18 (decision of 14/12/2026): the device identifier the SDK declares at enrollment (`deviceId` member), so the server can
 * keep a suspended device suspended after `reset()` + `enroll()` with another account. Android: `Settings.Secure.ANDROID_ID`, since
 * Android 8 stable per app signing key, Android user and device; it survives a reinstall and changes on factory reset. The value is
 * declared by the app, not attested: a rooted device can forge it. The server stores only a keyed pseudonym of it.
 */
internal object DeviceIdentifier {
    /** The ANDROID_ID many early devices and emulators shared: says nothing about the device, never sent. */
    const val SHARED_ANDROID_ID = "9774d56d682e549c"
    private val WIRE = Regex("^[0-9a-f][0-9a-f-]{7,63}$")

    /** The value lowercased when it has the wire form (8 to 64 of hex and '-') and is not the shared id; else null. */
    fun acceptable(value: String?): String? {
        val lower = value?.trim()?.lowercase(java.util.Locale.ROOT) ?: return null
        return lower.takeIf { WIRE.matches(it) && it != SHARED_ANDROID_ID }
    }

    /** `Settings.Secure.ANDROID_ID` of this app and user, or null when unreadable. */
    @android.annotation.SuppressLint("HardwareIds") // the identifier is the point (G18); the server keeps only a pseudonym
    fun read(context: android.content.Context): String? = try {
        acceptable(android.provider.Settings.Secure.getString(context.contentResolver, android.provider.Settings.Secure.ANDROID_ID))
    } catch (_: Exception) {
        null
    }
}

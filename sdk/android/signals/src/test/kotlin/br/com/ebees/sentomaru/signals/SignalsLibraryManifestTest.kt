package br.com.ebees.sentomaru.signals

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test
import java.io.File

/**
 * Shield #2: a host app merges this library's manifest. It must add no permission (the screen shield's
 * `DETECT_SCREEN_*` belong to the app that installs [ScreenShield]) and only the launcher-intent `<queries>` of D-24d plus the SENDTO smsto intent of #914.
 */
class SignalsLibraryManifestTest {
    private val manifest: String by lazy {
        File(requireNotNull(System.getProperty("sentomaru.signalsLibraryManifest")) { "sentomaru.signalsLibraryManifest not set" })
            .readText().replace(Regex("<!--.*?-->", RegexOption.DOT_MATCHES_ALL), "")
    }

    @Test
    fun theLibraryDeclaresNoPermissionAtAll() {
        assertFalse(manifest, manifest.contains("uses-permission"))
        assertFalse(manifest.contains("DETECT_SCREEN"))
        assertFalse(manifest.contains("QUERY_ALL_PACKAGES"))
    }

    /** #914 (coordinator, 23/12/2026): the launcher intent and the SENDTO smsto intent, nothing else. */
    @Test
    fun queriesAreOnlyTheLauncherAndSmsIntents() {
        assertEquals(1, Regex("<queries>").findAll(manifest).count())
        val intents = Regex("<intent>(.*?)</intent>", RegexOption.DOT_MATCHES_ALL).findAll(manifest)
            .map { it.groupValues[1].replace(Regex("\\s+"), " ").trim() }.toSet()
        assertEquals(
            setOf(
                "<action android:name=\"android.intent.action.MAIN\" /> <category android:name=\"android.intent.category.LAUNCHER\" />",
                "<action android:name=\"android.intent.action.SENDTO\" /> <data android:scheme=\"smsto\" />",
            ),
            intents,
        )
        assertFalse(manifest.contains("<package"))
        assertFalse(manifest.contains("<application"))
    }
}

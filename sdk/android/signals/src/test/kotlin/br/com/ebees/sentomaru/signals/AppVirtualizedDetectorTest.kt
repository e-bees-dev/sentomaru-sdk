package br.com.ebees.sentomaru.signals

import android.content.Context
import br.com.ebees.sentomaru.signals.detectors.AppVirtualizedDetector
import br.com.ebees.sentomaru.signals.detectors.AppVirtualizedSource
import org.junit.Assert.*
import org.junit.Test
import java.io.IOException
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset

/**
 * Android RASP `app_virtualized` (catalog 1.21.0): the Context reports the data and code paths and the uid, with a double of the
 * five reads. No container was run on a device; these tests are the whole proof of the logic.
 */
class AppVirtualizedDetectorTest {
    private val clock = Clock.fixed(Instant.parse("2026-11-25T01:00:00Z"), ZoneOffset.UTC)
    private val context: Context = object : android.content.ContextWrapper(null) {}
    private val pkg = "com.example.shop"

    private class Source(
        val pkg: String,
        val data: () -> String,
        val code: () -> String = { "/data/app/~~abc==/com.example.shop-xyz==/base.apk" },
        val uid: Int = 10441,
        val installed: () -> Int? = { 10441 },
    ) : AppVirtualizedSource {
        override fun packageName() = pkg
        override fun dataDir() = data()
        override fun sourceDir() = code()
        override fun myUid() = uid
        override fun installedUid() = installed()
    }

    private fun run(s: Source) = AppVirtualizedDetector(clock) { s }.detect(context)
    private fun src(data: String = "/data/user/0/$pkg", code: String = "/data/app/~~abc==/$pkg-xyz==/base.apk", installed: Int? = 10441) =
        Source(pkg, { data }, { code }, 10441, { installed })

    @Test fun anOrdinaryInstallIsNotDetectedAndEveryCheckRan() {
        val o = run(src())
        assertEquals("app_virtualized", o.capabilityId)
        assertEquals(SignalState.NOT_DETECTED, o.state)
        assertEquals("none", o.detail["indicators"])
        assertNull(o.detail["partial"])
        assertEquals("client_observed", o.source)
    }

    @Test fun everyNormalDataRootIsAccepted() {
        for (dir in listOf("/data/data/$pkg", "/data/user/0/$pkg", "/data/user/10/$pkg", "/data/user_de/0/$pkg",
            "/mnt/expand/1f2e3d4c-aaaa-bbbb-cccc-0123456789ab/user/0/$pkg")) {
            assertEquals(dir, SignalState.NOT_DETECTED, run(src(data = dir)).state)
        }
    }

    @Test fun aDataDirRelocatedUnderAHostIsDetected() {
        for (dir in listOf("/data/user/0/com.host.container/virtual/data/user/0/$pkg", "/data/user/0/com.host/files/$pkg",
            "/data/user/0/$pkg/../com.other", "/sdcard/clone/$pkg", "/data/user/0/${pkg}x", "/data/user/abc/$pkg")) {
            val o = run(src(data = dir))
            assertEquals(dir, SignalState.DETECTED, o.state)
            assertEquals(dir, "data_dir_foreign", o.detail["indicators"])
        }
    }

    @Test fun anApkKeptInsideADataDirectoryOrSharedStorageIsDetected() {
        for (code in listOf("/data/user/0/com.host/virtual/app/$pkg/base.apk", "/data/data/com.host/clone.apk", "/sdcard/Download/x.apk", "/storage/emulated/0/x.apk")) {
            val o = run(src(code = code))
            assertEquals(code, SignalState.DETECTED, o.state)
            assertEquals(code, "source_dir_foreign", o.detail["indicators"])
        }
    }

    @Test fun systemAndOemCodePathsAreNotAMatch() {
        for (code in listOf("/system/app/Shop/Shop.apk", "/product/priv-app/Shop/Shop.apk", "/oem/app/Shop.apk", "/mnt/expand/uuid/app/x/base.apk")) {
            assertEquals(code, SignalState.NOT_DETECTED, run(src(code = code)).state)
        }
    }

    @Test fun aMissingPackageOrAnotherUidIsAUidMismatch() {
        for (installed in listOf(null, 10999, 0)) {
            val o = run(src(installed = installed))
            assertEquals(installed.toString(), SignalState.DETECTED, o.state)
            assertEquals("uid_mismatch", o.detail["indicators"])
        }
    }

    @Test fun severalIndicatorsAreListedInAFixedOrder() {
        val o = run(src(data = "/data/user/0/com.host/virtual/$pkg", code = "/data/data/com.host/x.apk", installed = null))
        assertEquals("data_dir_foreign,source_dir_foreign,uid_mismatch", o.detail["indicators"])
    }

    @Test fun aReadThatFailsMakesThatCheckPartialAndTheStateUnknownUnlessSomethingWasFound() {
        val boom = { throw IOException("denied") }
        val noData = run(Source(pkg, boom))
        assertEquals(SignalState.UNKNOWN, noData.state)
        assertEquals("data_dir_foreign", noData.detail["partial"])
        val noCode = run(Source(pkg, { "/data/user/0/$pkg" }, boom))
        assertEquals("source_dir_foreign", noCode.detail["partial"])
        val noUid = run(Source(pkg, { "/data/user/0/$pkg" }, installed = { throw SecurityException("x") }))
        assertEquals(SignalState.UNKNOWN, noUid.state)
        assertEquals("uid_mismatch", noUid.detail["partial"])
        val found = run(Source(pkg, { "/data/user/0/com.host/virtual/$pkg" }, installed = { throw SecurityException("x") }))
        assertEquals(SignalState.DETECTED, found.state)
        assertEquals("uid_mismatch", found.detail["partial"])
    }

    @Test fun anEmptyDataDirOrPackageNameIsUnknownNotClean() {
        assertEquals(SignalState.UNKNOWN, run(Source(pkg, { "" })).state)
        assertEquals(SignalState.UNKNOWN, run(Source("", { "/data/user/0/" })).state)
    }

    @Test fun theObservationNeverCarriesAPathAPackageOrAUid() {
        val o = run(src(data = "/data/user/0/com.secret.host/virtual/$pkg", code = "/sdcard/secret-dir/x.apk", installed = 10777))
        val text = o.toString()
        for (leak in listOf("secret", "com.host", pkg, "10441", "10777", "/sdcard")) assertFalse(leak, text.contains(leak))
        assertTrue(o.detail.values.all { v -> v.split(',').all { it in setOf("none", "data_dir_foreign", "source_dir_foreign", "uid_mismatch") } })
    }

    @Test fun theBudgetIsSmall() {
        assertTrue(AppVirtualizedDetector(clock) { src() }.budgetMs in 1L..10L)
    }
}

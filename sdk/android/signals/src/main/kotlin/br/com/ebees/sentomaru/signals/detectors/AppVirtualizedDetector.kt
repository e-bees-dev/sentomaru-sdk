package br.com.ebees.sentomaru.signals.detectors

import android.content.Context
import android.content.pm.PackageManager
import android.os.Process
import br.com.ebees.sentomaru.signals.*
import java.time.Clock

/**
 * Android RASP `app_virtualized` (catalog 1.21.0, consultive, opt-in, Android only): is the app running inside a virtual
 * container or clone host (VirtualApp family, parallel-space style apps) instead of as its own installed package. Reads only
 * what the app's own Context reports; no hidden API, no NDK. A call that fails is a check that did not run (UNKNOWN), never clean.
 *
 * Indicators: `data_dir_foreign` (the app data directory is not `<data root>/<own package>`: a container relocates it under
 * the host's own data), `source_dir_foreign` (the code path is inside a data directory or shared storage: a container keeps the
 * guest APK there) and `uid_mismatch` (the package manager has no package with this name, or gives it another uid than the
 * running process: the guest shares the host's uid). The OEM "Dual Apps" and work profile run as a separate user with a normal
 * data directory and uid, so they are NOT flagged: a limit, not a feature. Fixed codes only.
 */
interface AppVirtualizedSource {
    fun packageName(): String
    fun dataDir(): String
    fun sourceDir(): String
    fun myUid(): Int
    /** The uid the package manager has for this package, or null when no package with this name is installed. Throws when it cannot ask. */
    fun installedUid(): Int?
}

class AndroidAppVirtualizedSource(private val context: Context) : AppVirtualizedSource {
    override fun packageName(): String = context.packageName
    override fun dataDir(): String = context.applicationInfo.dataDir
    override fun sourceDir(): String = context.applicationInfo.sourceDir
    override fun myUid(): Int = Process.myUid()
    override fun installedUid(): Int? = try {
        context.packageManager.getPackageUid(context.packageName, 0)
    } catch (_: PackageManager.NameNotFoundException) {
        null
    }
}

class AppVirtualizedDetector(
    private val clock: Clock = Clock.systemUTC(),
    private val sourceFor: (Context) -> AppVirtualizedSource = { AndroidAppVirtualizedSource(it) },
) : SignalDetector {
    override val capabilityId = "app_virtualized"
    override val version = "1.0.0"
    override val budgetMs = 3L

    companion object {
        private val OWN_DATA_ROOT = Regex("^(/data/data|/data/user/\\d+|/data/user_de/\\d+|/mnt/expand/[0-9a-fA-F-]+/user(_de)?/\\d+)/")
        private val CODE_IN_DATA = listOf("/data/data/", "/data/user/", "/data/user_de/", "/storage/", "/sdcard/", "/mnt/sdcard/")

        /** True when [dataDir] is exactly `<data root>/<package>`. */
        internal fun dataDirIsOwn(dataDir: String, pkg: String): Boolean {
            val m = OWN_DATA_ROOT.find(dataDir) ?: return false
            return dataDir.substring(m.value.length) == pkg
        }

        internal fun sourceDirIsForeign(sourceDir: String): Boolean = CODE_IN_DATA.any { sourceDir.startsWith(it) }
    }

    override fun detect(context: Context): SignalObservation =
        Evidence.collect(capabilityId, version, clock.instant().toString()) { e ->
            val source = sourceFor(context)
            val pkg = e.probe("data_dir_foreign") { source.packageName().also { require(it.isNotBlank()) { "empty" } } }
            val dataDir = e.probe("data_dir_foreign") { source.dataDir().also { require(it.isNotBlank()) { "empty" } } }
            if (pkg != null && dataDir != null && !dataDirIsOwn(dataDir, pkg)) e.found("data_dir_foreign")
            val sourceDir = e.probe("source_dir_foreign") { source.sourceDir().also { require(it.isNotBlank()) { "empty" } } }
            if (sourceDir != null && sourceDirIsForeign(sourceDir)) e.found("source_dir_foreign")
            val mine = e.probe("uid_mismatch") { source.myUid() }
            val installed = e.probe("uid_mismatch") { source.installedUid() ?: -1 }
            if (mine != null && installed != null && installed != mine) e.found("uid_mismatch")
        }
}

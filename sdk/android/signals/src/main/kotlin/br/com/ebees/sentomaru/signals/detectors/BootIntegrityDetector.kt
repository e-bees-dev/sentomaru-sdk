package br.com.ebees.sentomaru.signals.detectors

import android.content.Context
import br.com.ebees.sentomaru.signals.*
import java.io.File
import java.time.Clock

/**
 * Android RASP `boot_integrity` (catalog 1.20.0, consultive, opt-in, Android only): what the boot chain and the kernel say about the
 * device, read without a hidden API: the kernel command line (`/proc/cmdline`) and the SELinux mode (`/sys/fs/selinux/enforce`).
 * A denied, missing or empty read is a check that did not run (UNKNOWN), never a clean answer.
 *
 * Indicators: `bootloader_unlocked` (`androidboot.verifiedbootstate=orange`, `androidboot.vbmeta.device_state=unlocked` or
 * `androidboot.flash.locked=0`), `boot_state_custom` (`androidboot.verifiedbootstate=yellow` or `red`: a custom key or a failed
 * verification; a locked custom ROM is legitimate) and `selinux_permissive` (the enforce file says `0`). Fixed codes only.
 */
interface BootIntegritySource {
    /** The kernel command line of the device, or throws when it cannot be read. */
    fun cmdline(): String
    /** The content of the SELinux enforce file, or throws when it cannot be read. */
    fun selinuxEnforce(): String
}

class AndroidBootIntegritySource : BootIntegritySource {
    private fun readSmall(path: String): String = File(path).inputStream().use { input ->
        val buffer = ByteArray(8192)
        val n = input.read(buffer)
        if (n <= 0) "" else String(buffer, 0, n, Charsets.UTF_8)
    }
    override fun cmdline(): String = readSmall("/proc/cmdline")
    override fun selinuxEnforce(): String = readSmall("/sys/fs/selinux/enforce")
}

class BootIntegrityDetector(
    private val clock: Clock = Clock.systemUTC(),
    private val source: BootIntegritySource = AndroidBootIntegritySource(),
) : SignalDetector {
    override val capabilityId = "boot_integrity"
    override val version = "1.0.0"
    override val budgetMs = 5L

    companion object {
        /** Value of one `key=value` token of a command line, or null when the key is absent. */
        internal fun token(cmdline: String, key: String): String? =
            cmdline.trim().split(Regex("\\s+")).firstOrNull { it.startsWith("$key=") }?.substringAfter('=')?.lowercase()
    }

    override fun detect(context: Context): SignalObservation =
        Evidence.collect(capabilityId, version, clock.instant().toString()) { e ->
            val cmdline = e.probe("bootloader_unlocked") { source.cmdline().also { require(it.isNotBlank()) { "empty" } } }
            if (cmdline == null) {
                e.notRun("boot_state_custom")
            } else {
                val state = token(cmdline, "androidboot.verifiedbootstate")
                val vbmeta = token(cmdline, "androidboot.vbmeta.device_state")
                val locked = token(cmdline, "androidboot.flash.locked")
                if (state == null && vbmeta == null && locked == null) {
                    // The device does not expose any boot-state token: the check could not be answered.
                    e.notRun("bootloader_unlocked"); e.notRun("boot_state_custom")
                } else {
                    if (state == "orange" || vbmeta == "unlocked" || locked == "0") e.found("bootloader_unlocked")
                    if (state == "yellow" || state == "red") e.found("boot_state_custom")
                }
            }
            val enforce = e.probe("selinux_permissive") { source.selinuxEnforce().trim().also { require(it == "0" || it == "1") { "unexpected" } } }
            if (enforce == "0") e.found("selinux_permissive")
        }
}

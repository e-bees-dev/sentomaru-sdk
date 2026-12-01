package probe

import br.com.ebees.sentomaru.sdk.InstallationKeys
import br.com.ebees.sentomaru.sdk.InstallationRecord
import br.com.ebees.sentomaru.sdk.InstallationStore
import br.com.ebees.sentomaru.sdk.KeyMaterial
import br.com.ebees.sentomaru.sdk.SentomaruClient

private class MemoryStore : InstallationStore {
    var value: InstallationRecord? = null
    override fun read() = value
    override fun write(record: InstallationRecord?) { value = record }
}

/** `state()` of an empty store touches no key. */
private object NoKeys : InstallationKeys {
    override fun exists(alias: String) = false
    override fun generate(alias: String, challenge: ByteArray, strongBox: Boolean): KeyMaterial = error("unused")
    override fun material(alias: String): KeyMaterial = error("unused")
    override fun sign(alias: String, bytes: ByteArray): ByteArray = error("unused")
    override fun delete(alias: String) {}
    override fun deleteOwned(prefix: String) {}
}

actual fun freshProbeClient(): ProbeClient = AndroidProbeClient(SentomaruClient(probeConfig(), NoKeys, MemoryStore()))

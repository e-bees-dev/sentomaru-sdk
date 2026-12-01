@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package probe

import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlin.coroutines.suspendCoroutine
import probe.bridge.SentomaruKmpProbeBridge

actual class PlatformContext

actual fun createProbeClient(context: PlatformContext): ProbeClient = IosProbeClient(SentomaruKmpProbeBridge())

/** Probe only: same facade, in-memory seams (see the Swift side for why). */
fun createProbeClientInMemory(): ProbeClient = IosProbeClient(SentomaruKmpProbeBridge(), inMemory = true)

/** Calls the Swift SDK through the @objc facade (completion handler), mapping the NSError text to [ProbeException]. */
internal class IosProbeClient(private val bridge: SentomaruKmpProbeBridge, private val inMemory: Boolean = false) : ProbeClient {
    override suspend fun state(): String = suspendCoroutine { cont ->
        val done = { value: String?, error: platform.Foundation.NSError? ->
            if (value != null) cont.resume(value) else cont.resumeWithException(ProbeException(error?.localizedDescription ?: "ChannelError"))
        }
        if (inMemory) bridge.stateWithMemoryStoreWithCompletion(done) else bridge.stateWithCompletion(done)
    }
}

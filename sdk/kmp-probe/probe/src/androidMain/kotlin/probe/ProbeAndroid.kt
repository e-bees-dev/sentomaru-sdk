package probe

import android.content.Context
import br.com.ebees.sentomaru.sdk.SentomaruClient
import br.com.ebees.sentomaru.sdk.SentomaruConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

actual class PlatformContext(val applicationContext: Context)

internal fun probeConfig() = SentomaruConfig("probe", "kmp-probe", "hml", setOf("consumer.example"), "https://consumer.example/enroll")

actual fun createProbeClient(context: PlatformContext): ProbeClient =
    AndroidProbeClient(SentomaruClient.initialize(context.applicationContext, probeConfig()))

/** Delegates straight to the native SDK type (no text bridge). Blocking Keystore/storage work stays off the caller. */
internal class AndroidProbeClient(private val client: SentomaruClient) : ProbeClient {
    override suspend fun state(): String = withContext(Dispatchers.IO) { client.state().name }
}

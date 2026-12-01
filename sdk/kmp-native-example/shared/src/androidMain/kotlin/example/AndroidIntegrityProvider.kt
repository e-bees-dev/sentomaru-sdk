package example

import android.content.Context
import br.com.ebees.sentomaru.core.SentomaruException
import br.com.ebees.sentomaru.sdk.SentomaruClient
import br.com.ebees.sentomaru.sdk.SentomaruConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Android implementation over the native SDK. The app builds the [SentomaruConfig] (its own scope and hosts). */
class AndroidIntegrityProvider(private val client: SentomaruClient) : IntegrityProvider {
    constructor(context: Context, config: SentomaruConfig) : this(SentomaruClient.initialize(context.applicationContext, config))

    // Keystore/storage calls block: never on the caller's (possibly main) thread.
    override suspend fun snapshot(): IntegrityOutcome = withContext(Dispatchers.IO) {
        try {
            IntegrityOutcome.Ok(client.state().name, client.sessionId())
        } catch (e: SentomaruException) {
            IntegrityOutcome.Failed(e.error.code) // the stable code, unchanged
        }
    }
}

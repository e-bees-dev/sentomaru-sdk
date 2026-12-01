package example

import android.app.Activity
import android.os.Bundle
import android.widget.TextView
import br.com.ebees.sentomaru.sdk.SentomaruConfig
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

/** Shows the native `state()`/`sessionId()` through the shared [IntegrityProvider]. No enroll, no network. */
class MainActivity : Activity() {
    private val scope = CoroutineScope(Dispatchers.Default)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val view = TextView(this).apply { text = "..."; setPadding(32, 64, 32, 32) }
        setContentView(view)
        // Placeholder scope and host: a real app uses its own organization, app, environment and consumer endpoints.
        val config = SentomaruConfig("example", "kmp-example", "hml", setOf("consumer.example"), "https://consumer.example/enroll")
        val provider: IntegrityProvider = AndroidIntegrityProvider(this, config)
        scope.launch {
            val text = describe(provider.snapshot())
            runOnUiThread { view.text = text }
        }
    }
}

package example

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import br.com.ebees.sentomaru.kmp.PlatformContext
import br.com.ebees.sentomaru.kmp.createSentomaruClient

class MainActivity : ComponentActivity() {
    // Owned by the Activity, not by the composition; the application Context is what the module needs.
    private val client by lazy { createSentomaruClient(exampleConfig(), PlatformContext(applicationContext)) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent { App(client) }
    }
}

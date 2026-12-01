package example

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import br.com.ebees.sentomaru.kmp.SentomaruClient
import br.com.ebees.sentomaru.kmp.SentomaruConfig
import br.com.ebees.sentomaru.kmp.SentomaruException

/** Placeholder scope and host: a real app uses its own organization, app, environment and consumer endpoints. */
fun exampleConfig() = SentomaruConfig("example", "compose-example", "hml", setOf("consumer.example"), "https://consumer.example/enroll")

fun describeState(state: String?, error: String?): String = when {
    error != null -> "error=$error"
    state != null -> "state=$state"
    else -> "..."
}

/**
 * The client is created OUTSIDE the composition (by the Activity / the iOS view controller) and passed in: a `remember` is not a safe
 * owner of security state (it is dropped with the composition). The calls suspend and run off the main thread inside the module.
 */
@Composable
fun App(client: SentomaruClient) {
    var state by mutableStateOf<String?>(null)
    var error by mutableStateOf<String?>(null)
    LaunchedEffect(client) {
        try {
            state = client.state().name
        } catch (e: SentomaruException) {
            error = e.code // the stable code of the native SDK, unchanged
        }
    }
    MaterialTheme {
        Column(Modifier.padding(32.dp)) { Text(describeState(state, error)) }
    }
}

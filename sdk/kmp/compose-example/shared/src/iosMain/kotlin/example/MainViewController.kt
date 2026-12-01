package example

import androidx.compose.ui.window.ComposeUIViewController
import br.com.ebees.sentomaru.kmp.PlatformContext
import br.com.ebees.sentomaru.kmp.createSentomaruClient

/** Called by the Swift host. The client is created here, once per view controller, not inside the composition. */
fun MainViewController() = createSentomaruClient(exampleConfig(), PlatformContext()).let { client -> ComposeUIViewController { App(client) } }

package br.com.ebees.sentomaru.lab

import androidx.compose.ui.window.ComposeUIViewController
import br.com.ebees.sentomaru.kmp.PlatformContext
import br.com.ebees.sentomaru.kmp.createSentomaruClient

/** Chamada pelo host Swift, que lê o `lab-config.json` do bundle e passa o texto (ou null) e o modo de lançamento (`auto`, `policy` ou null). */
fun LabViewController(configText: String?, autorunMode: String? = null) = ComposeUIViewController {
    LabApp(configText, autorun = autorunActions(autorunMode)) { config -> createSentomaruClient(config, PlatformContext()) }
}

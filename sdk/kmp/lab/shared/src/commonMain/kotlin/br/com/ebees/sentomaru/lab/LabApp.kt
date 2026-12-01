package br.com.ebees.sentomaru.lab

import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import br.com.ebees.sentomaru.kmp.SentomaruClient
import br.com.ebees.sentomaru.kmp.SentomaruConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private val SPLASH_TOP = Color(0xFF060A1C)
private val SPLASH_BOTTOM = Color(0xFF0C1D4A)
private val HALO = Color(0xFF2A6BFF)
private val CAPTION = Color(0xFFB8CCF2)
private val BAR = Color(0xFF4D9EFF)

/** Texto do rótulo da legenda do splash. O logo em PNG não entra neste corte (ver README): a marca é o texto. */
const val SPLASH_CAPTION = "Laboratório de eventos · HML"

/** Modo de lançamento sem toque (iOS: `-labauto` = roteiro, `-labpolicy` = roteiro e eventos das políticas): os botões que uma execução escolhida apertaria, em ordem. */
fun autorunActions(mode: String?): List<LabAction> = when (mode) {
    "auto" -> listOf(LabAction.RUN_ALL)
    "policy" -> listOf(LabAction.RUN_ALL, LabAction.RUN_POLICY)
    else -> emptyList()
}

/**
 * Splash (kmp-desenho §14.1, especificação §3) e a tela de botões. [configText] é o `lab-config.json` que o host leu (ou null);
 * [clientFactory] cria o cliente com o contexto da plataforma e é chamada FORA da thread principal.
 */
@Composable
fun LabApp(configText: String?, http: LabHttp = platformLabHttp(), autorun: List<LabAction> = emptyList(), reattest: LabReattestPlatform? = null, clientFactory: (SentomaruConfig) -> SentomaruClient) {
    var splashDone by remember { mutableStateOf(false) }
    MaterialTheme {
        if (!splashDone) Splash { splashDone = true } else LabScreen(configText, clientFactory, http, autorun, reattest)
    }
}

@Composable
private fun Splash(onDone: () -> Unit) {
    var phase by remember { mutableStateOf(0) } // 0 entrada (0,9 s), 1 parada (1,6 s), 2 saída (0,6 s)
    val enter by animateFloatAsState(if (phase >= 0) 1f else 0f, tween(900), label = "enter")
    val fade by animateFloatAsState(if (phase >= 2) 0f else 1f, tween(600), label = "exit")
    LaunchedEffect(Unit) { delay(900); phase = 1; delay(1600); phase = 2; delay(600); onDone() }
    Box(Modifier.fillMaxSize().background(Brush.verticalGradient(listOf(SPLASH_TOP, SPLASH_BOTTOM))).alpha(fade), contentAlignment = Alignment.Center) {
        Box(Modifier.fillMaxWidth(0.72f).height(160.dp).alpha(0.55f * enter).background(Brush.radialGradient(listOf(HALO, Color.Transparent))))
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text("SENTOMARU", color = Color.White, fontSize = (30 + 4 * enter).sp)
            Text(SPLASH_CAPTION, color = CAPTION, modifier = Modifier.padding(top = 12.dp))
            Box(Modifier.padding(top = 32.dp).fillMaxWidth(0.34f).height(2.dp).background(Color(0x33FFFFFF)))
            Box(Modifier.fillMaxWidth(0.34f * enter).height(2.dp).background(BAR))
        }
    }
}

@Composable
private fun LabScreen(configText: String?, clientFactory: (SentomaruConfig) -> SentomaruClient, http: LabHttp, autorun: List<LabAction>, reattest: LabReattestPlatform?) {
    val shown = remember { mutableStateListOf<String>() }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    val log = remember { LabLog(sink = ::platformLog, smokeSink = { platformLog("${LabLog.SMOKE_TAG} $it") }) }
    val runner = remember {
        LabRunner(
            configProvider = { LabConfig.parse(configText ?: throw LabFailure("sem-lab-config")) },
            clientFactory = clientFactory, http = http, log = log, reattestPlatform = reattest,
        )
    }
    log.onChange = { shown.clear(); shown.addAll(log.visible()) }
    LaunchedEffect(Unit) {
        if (autorun.isNotEmpty()) {
            busy = true
            try { withContext(Dispatchers.Default) { for (a in autorun) runner.execute(a) } } finally { busy = false }
        }
    }
    Column(Modifier.fillMaxSize().statusBarsPadding().padding(16.dp)) {
        Text("Laboratório de eventos · KMP · HML", style = MaterialTheme.typography.titleMedium)
        Column(Modifier.weight(1f).verticalScroll(rememberScrollState())) {
            for (group in LabGroup.entries) {
                Text(group.title, style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(top = 12.dp, bottom = 4.dp))
                for (a in LabAction.entries.filter { it.group == group }) {
                    Button(
                        onClick = { scope.launch { busy = true; try { withContext(Dispatchers.Default) { runner.execute(a) } } finally { busy = false } } },
                        enabled = !busy,
                        modifier = Modifier.fillMaxWidth().height(52.dp).padding(vertical = 2.dp),
                    ) { Text(a.label) }
                }
            }
        }
        Column(Modifier.fillMaxWidth().height(180.dp).verticalScroll(rememberScrollState())) {
            for (l in shown) Text(l, style = MaterialTheme.typography.bodySmall)
        }
    }
}

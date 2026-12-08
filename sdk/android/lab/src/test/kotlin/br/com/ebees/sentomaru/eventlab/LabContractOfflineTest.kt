package br.com.ebees.sentomaru.eventlab

import br.com.ebees.sentomaru.signals.SignalObservation
import br.com.ebees.sentomaru.signals.SignalState
import br.com.ebees.sentomaru.signals.SignalsSnapshot
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * O que o laboratório prova SEM rede nem aparelho sobre o que o SDK Android emite: a versão 1.0.0-rc.2 (pacotes locais),
 * o formato do evento de sinais (o que vai em `x-sentomaru-signals`) e que o cliente não envia o que o servidor deriva
 * (`attested_version_code` do vetor de replay, contrato de treino de ML: `export=drop`, `contracts/ml/training-event-schema-v2.json`).
 */
class LabContractOfflineTest {
    private val forbidden = listOf("attested_version_code", "attestedVersionCode", "versionCode", "version_code")

    @Test fun versaoDoSdkEIgualAoPacoteLocalRc1() {
        val props = File("../gradle.properties").readLines().first { it.startsWith("sentomaru.sdkVersion=") }.substringAfter('=')
        assertEquals("1.0.0-rc.2", props)
        val cls = Class.forName("br.com.ebees.sentomaru.sdk.SdkModesJson")
        val f = cls.getDeclaredField("SDK_VERSION").apply { isAccessible = true }
        assertEquals(props, f.get(null))
    }

    private fun snapshot() = SignalsSnapshot("1.15.0", "2026-11-23T12:00:00.000Z", 12, listOf(
        SignalObservation("root_indicated", "1.0.0", SignalState.NOT_DETECTED, observedAt = "2026-11-23T12:00:00.000Z"),
        SignalObservation("app_signing_digest", "1.0.0", SignalState.DETECTED, observedAt = "2026-11-23T12:00:00.000Z", detail = mapOf("match" to "true")),
    ))

    @Test fun eventoDeSinaisTemOsCamposDoContrato() {
        val json = snapshot().toJson()
        for (k in listOf("catalogVersion", "collectedAt", "durationMs", "observations", "capabilityId", "version", "state", "source", "observedAt", "detail"))
            assertTrue(k, json.contains("\"$k\""))
        assertTrue(json.contains("\"source\":\"client_observed\""))
        assertTrue(json.all { it.code in 0x20..0x7E })
        assertTrue(json.length <= 4096)
    }

    @Test fun clienteNaoEnviaCampoQueOServidorDeriva() {
        val json = snapshot().toJson()
        for (name in forbidden + "platform") assertFalse(name, json.contains(name))
        // O corpo de enroll também: só chave, desafio, cadeia e `sdkModes` (sdk, sdkVersion, enforce, installationResponse, playIntegrity).
        val body = Class.forName("br.com.ebees.sentomaru.sdk.SdkModesJson").declaredFields.map { it.name }
        assertTrue(body.containsAll(listOf("SDK", "SDK_VERSION")))
        assertTrue(body.none { n -> forbidden.any { n.equals(it, true) } })
    }

    @Test fun logDoLabNuncaImprimeOCampoProibido() {
        val out = ArrayList<String>()
        LabLog(logcat = { out.add(it) }, persist = {}).line("Snapshot RASP", "OK", "campos: catalogVersion,collectedAt,durationMs,observations=12")
        assertTrue(out.none { l -> forbidden.any { l.contains(it) } })
    }
}

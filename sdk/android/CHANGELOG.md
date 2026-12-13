# Changelog

## Não lançado

- rc.3: tipo de recusa `updateRequired` e resultado `update` ("Atualize o app.") para a regra `appBuild` da política (`APP_BUILD_OUTDATED` ou `challengeKind: "app_update"`). Valor novo no fim: um `switch` exaustivo sobre o tipo precisa tratá-lo.
- rc.3 (aditivo, nada publicado): `SentomaruVerdict` e `SentomaruOutcome` dizem o que fazer com cada resposta do gate (`fromResponse`) e com cada código de erro do SDK (`fromErrorCode`), sobre a mesma tabela do #638. Só a resposta do servidor decide; observe não bloqueia; código desconhecido bloqueia sem repetir. Quem não chama não muda.
- Depois da 1.0.0-rc.2 (código da `main` posterior a `d05ad928d`, ainda sob o rótulo `1.0.0-rc.2`; sai numa rc nova): recusas do gate classificadas (`SentomaruRefusal`, `SentomaruRefusalTable`, #638, e `challengeKind: "presence_signature"`, contrato v1.25) e a assinatura opcional da coordenada em `x-sentomaru-location` (#507).

## 1.0.0-rc.3 (candidato interno)

- A lista de malware conhecido pode ser restaurada e atualizada pelo SDK. Inclui pinos por ambiente e verificação da identidade assinada da chave (#733).

## 1.0.0-rc.2 (pré-release, 08/12/2026)

- Plano 44, G10-1: `ScreenShield.protect(Dialog | Window | PopupWindow)` (API pública nova, no módulo `signals`) marca uma janela que a tela abre por conta própria (diálogo, bottom sheet, popup), que não herda as marcas da `Activity`: `FLAG_SECURE`, sobreposição escondida (API 31, com `HIDE_OVERLAY_WINDOWS`), filtro de toque e dado sensível (API 34). Devolve `ShieldedWindow` (o que foi aplicado). Opt-in: nada muda sem a chamada. Não medido em aparelho.
- Plano 44: `SignalsCatalog` passa a declarar o catálogo 1.22.0 (que acrescenta `call_active` no iOS). O plugin Flutter e os híbridos passam a ligar os detectores opt-in já existentes (`deviceThreatDetectors`, `screenDetectors`, `sessionDetectors`) e consomem estas coordenadas.
- `SentomaruConfig.wrapper` (parâmetro novo, opcional, no fim; plano 43, lacuna 8): a camada híbrida se nomeia (`flutter`, `react_native`, `unity`, `kmp`, `capacitor` ou `cordova`; outro valor é recusado) e o `sdkModes.sdk` da inscrição vira `sentomaru_android+<wrapper>`. Ausente, nada muda (`sentomaru_android`). `sdkVersion` passa a `1.0.0-rc.2`. Nada publicado.

## 1.0.0-rc.1

Primeira candidata da numeração reiniciada em 22/11/2026 (nada foi publicado em registro público antes). Sem histórico anterior neste arquivo; o que a candidata prova e o que não prova está em `docs/sdk/matriz-sdk-aparelho.md`.

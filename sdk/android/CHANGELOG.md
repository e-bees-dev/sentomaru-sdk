# Changelog

## Não lançado

- Plano 44, G10-1: `ScreenShield.protect(Dialog | Window | PopupWindow)` (API pública nova, no módulo `signals`) marca uma janela que a tela abre por conta própria (diálogo, bottom sheet, popup), que não herda as marcas da `Activity`: `FLAG_SECURE`, sobreposição escondida (API 31, com `HIDE_OVERLAY_WINDOWS`), filtro de toque e dado sensível (API 34). Devolve `ShieldedWindow` (o que foi aplicado). Opt-in: nada muda sem a chamada. Não medido em aparelho.
- Plano 44: `SignalsCatalog` passa a declarar o catálogo 1.22.0 (que acrescenta `call_active` no iOS). O plugin Flutter e os híbridos passam a ligar os detectores opt-in já existentes (`deviceThreatDetectors`, `screenDetectors`, `sessionDetectors`) e consomem estas coordenadas. A versão fica em `1.0.0-rc.2`: a árvore só pode estar um rc à frente da versão-alvo da Action (`sdk/published-versions.json`, `1.0.0-rc.1`), e o `1.0.0-rc.2` nunca foi publicado.

## 1.0.0-rc.2 (não publicado)

- `SentomaruConfig.wrapper` (parâmetro novo, opcional, no fim; plano 43, lacuna 8): a camada híbrida se nomeia (`flutter`, `react_native`, `unity`, `kmp`, `capacitor` ou `cordova`; outro valor é recusado) e o `sdkModes.sdk` da inscrição vira `sentomaru_android+<wrapper>`. Ausente, nada muda (`sentomaru_android`). `sdkVersion` passa a `1.0.0-rc.2`. Nada publicado.

## 1.0.0-rc.1

Primeira candidata da numeração reiniciada em 22/11/2026 (nada foi publicado em registro público antes). Sem histórico anterior neste arquivo; o que a candidata prova e o que não prova está em `docs/sdk/matriz-sdk-aparelho.md`.

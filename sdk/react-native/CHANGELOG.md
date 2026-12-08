# Changelog

## Não lançado

- Plano 44 (marca de tela e lista de malware; mudança do contrato `hybrid-bridge-v1`, que nunca foi publicada acima do `1.0.0-rc.1`): `markScreen`, `unmarkScreen` e `updateMalwareList` saíram de `flutterOnly` e entraram na lista de métodos. Fachada: `markScreen(screen, secure?)`, `unmarkScreen(screen)` e `updateMalwareList(json, publicKey: Uint8Array)`. No Android, a camada liga a `Activity` do app às marcas compartilhadas do núcleo (`ScreenMarks.shared`) no `onHostResume` e a solta no `onHostDestroy`. Enquanto há uma tela marcada, os toques alimentam `overlay`, `injected_touch` e o `BehaviorMonitor`, e com `secure` (ausente = `true`) a janela ganha `FLAG_SECURE`. A lista assinada é o que o `known_malware` lê; a chave pública passa em Base64 canônico. Id fora de `[a-z_]{1,32}` ou lista recusada é `ConfigurationError`. No iOS, o núcleo confere o id e não faz mais nada, porque o iOS não tem esses detectores. `screen_capture` no Android continua dependendo do `ScreenShield` instalado pelo host. Consultivo, só evidência; nada medido em aparelho.
- Plano 44 (paridade dos detectores de ameaça): `collectSignalsSnapshot` aceita `session`, `screen` e `deviceThreat` (`{ riskyAccessibilityPackages, knownInputMethodPackages }`, as listas do próprio app) e os repassa ao núcleo; no Android ligam `location_mock`, `call_active`, `screen_capture`, `screen_shared`, `a11y_risk`, `overlay`, `ime_untrusted`, `synthetic_input` e `known_malware`; no iOS, `call_active` e `screen_shared` (`screen_capture` `UNSUPPORTED`), e `deviceThreat` é ignorado. Ausente = desligado; nenhuma API removida. `overlay` e `injected_touch` ainda dependem da marca de tela, que esta camada não expõe; `screen_capture` no Android só conta com o `ScreenShield` instalado pelo host. Consultivo, só evidência; nada em aparelho.
- Plano 44: a opção `session` dos híbridos e `call_active` no catálogo iOS (1.22.0, `CXCallObserver`, `result=active`); o núcleo híbrido Android lê `deviceThreat` e `screen` no `collectSignalsSnapshot` (só o plugin Flutter os manda por ora). Consultivo, só evidência; nada em aparelho. Nenhuma API removida. A versão fica em `1.0.0-rc.2`: a árvore só pode estar um rc à frente da versão-alvo da Action (`sdk/published-versions.json`, `1.0.0-rc.1`), e o `1.0.0-rc.2` nunca foi publicado.

## 1.0.0-rc.2 (não publicado)

- Os wrappers se nomeiam no `sdkModes.sdk` da inscrição (plano 43, lacuna 8): `sentomaru_android+react_native` e `sentomaru_ios+react_native`. A camada manda `sdkWrapper` no `initialize` (`hybrid-bridge-v1`, `layerArgs`), o app não escolhe o nome e outro valor é `ConfigurationError`. Só informativo: a Prontidão conta as instalações por plataforma (`declaringByPlatform`). Sem mudança de API pública. Nada publicado. `createSentomaru(native, sdkWrapper?)` ganha o segundo argumento, que só a entrada do pacote preenche.

## 1.0.0-rc.1

- `SentomaruError.attestationReason` (getter novo, compatível): o motivo do 422 `hardware-not-proven` lido de ` attestation-reason=<token>` da mensagem de `ServerRejected:*`; nulo em servidor/bridge antigo e para outros códigos. `serverCode` e `userMessage` não mudam.

Primeira candidata da numeração reiniciada em 22/11/2026 (nada foi publicado em registro público antes). Sem histórico anterior neste arquivo; o que a candidata prova e o que não prova está em `docs/sdk/matriz-sdk-aparelho.md`.

# Changelog

## 1.0.0-rc.4 (pré-release, 20/12/2026)

- Sobe com o trem alinhado dos SDKs para `1.0.0-rc.4` (SDK Android `1.0.0-rc.4`, podspec e exemplo atualizados). Sem mudança de API pública; nada publicado neste commit.

## 1.0.0-rc.3 (pré-release, 16/12/2026; npm `@ebees/sentomaru-capacitor`, dist-tag `next`)

- #749 (dono, 15/12/2026): registro npm, escopo `@ebees`; `private: true` saiu e `publishConfig` é público. Publicado no npm em 16/12/2026 pelo dono (`sdk-wrappers-release.yml`, dist-tag `next`; o npm também deu `latest`, por ser a primeira versão do pacote: instale com a versão explícita ou `@next`).
- G14 (#754, aditivo, nada publicado): pinning da seção `network-pinning` no HTTP nativo do app. Android: `SentomaruNetworkPins` (`br.com.ebees.sentomaru.hybrid`, cópia do `sdk/hybrid-core`) num `OkHttpClient` de plugin. iOS: `SentomaruHybridPinning` do `SentomaruHybridCore` (`sessionConfiguration()` ou `registerForSharedSession()`). O `fetch` da página (WebView) fica fora. Sem dependência nova. Só teste de host; nada em aparelho.
- Peers opcionais `@capacitor/android` e `@capacitor/ios`: `>=7.6.9 <8.0.0 || >=8.4.3` (GHSA-rvm3-566m-v7fv). Um app em versão anterior passa a ter conflito de peer no `npm install`. O app de exemplo foi para `android`, `core` e `ios` 7.6.9; não foi compilado depois da troca.

## 1.0.0-rc.2 (pré-release, 08/12/2026: só o código-fonte, na tag `v1.0.0-rc.2` de `e-bees-dev/sentomaru-sdk`; pacote não publicado)

- Plano 44 (marca de tela e lista de malware; mudança do contrato `hybrid-bridge-v1`, publicada pela primeira vez nesta rc): `markScreen`, `unmarkScreen` e `updateMalwareList` saíram de `flutterOnly` e entraram na lista de métodos. Fachada: `markScreen(screen, secure?)`, `unmarkScreen(screen)` e `updateMalwareList(json, publicKey: Uint8Array)`; o iOS ganhou os três `CAP_PLUGIN_METHOD`. No Android, a camada liga a `Activity` do app às marcas compartilhadas do núcleo (`ScreenMarks.shared`) no `load` e no `handleOnResume`. Enquanto há uma tela marcada, os toques alimentam `overlay`, `injected_touch` e o `BehaviorMonitor`, e com `secure` (ausente = `true`) a janela ganha `FLAG_SECURE`. A lista assinada é o que o `known_malware` lê; a chave pública passa em Base64 canônico. Id fora de `[a-z_]{1,32}` ou lista recusada é `ConfigurationError`. No iOS, o núcleo confere o id e não faz mais nada, porque o iOS não tem esses detectores. `screen_capture` no Android continua dependendo do `ScreenShield` instalado pelo host. Consultivo, só evidência; nada medido em aparelho.
- Plano 44 (paridade dos detectores de ameaça): `collectSignalsSnapshot` aceita `session`, `screen` e `deviceThreat` (`{ riskyAccessibilityPackages, knownInputMethodPackages }`, as listas do próprio app) e os repassa ao núcleo; no Android ligam `location_mock`, `call_active`, `screen_capture`, `screen_shared`, `a11y_risk`, `overlay`, `ime_untrusted`, `synthetic_input` e `known_malware`; no iOS, `call_active` e `screen_shared` (`screen_capture` `UNSUPPORTED`), e `deviceThreat` é ignorado. Ausente = desligado; nenhuma API removida. `overlay` e `injected_touch` ainda dependem da marca de tela, que esta camada não expõe; `screen_capture` no Android só conta com o `ScreenShield` instalado pelo host. Consultivo, só evidência; nada em aparelho.
- Plano 44: a opção `session` dos híbridos e `call_active` no catálogo iOS (1.22.0, `CXCallObserver`, `result=active`); o núcleo híbrido Android lê `deviceThreat` e `screen` no `collectSignalsSnapshot` (só o plugin Flutter os manda por ora). Consultivo, só evidência; nada em aparelho. Nenhuma API removida.
- Os wrappers se nomeiam no `sdkModes.sdk` da inscrição (plano 43, lacuna 8): `sentomaru_android+capacitor` e `sentomaru_ios+capacitor`. A camada manda `sdkWrapper` no `initialize` (`hybrid-bridge-v1`, `layerArgs`), o app não escolhe o nome e outro valor é `ConfigurationError`. Só informativo: a Prontidão conta as instalações por plataforma (`declaringByPlatform`). Sem mudança de API pública. Nada publicado. `createSentomaru(native, sdkWrapper?)` ganha o segundo argumento, que só a entrada do pacote preenche.

## 1.0.0-rc.1

Primeira candidata da numeração reiniciada em 22/11/2026 (nada foi publicado em registro público antes). Sem histórico anterior neste arquivo; o que a candidata prova e o que não prova está em `docs/sdk/matriz-sdk-aparelho.md`.

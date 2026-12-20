# Changelog

## 1.0.0-rc.4 (pré-release, 20/12/2026)

- Sobe com o trem alinhado dos SDKs para `1.0.0-rc.4` (SDK Android `1.0.0-rc.4`, `plugin.xml` e `EnrollmentBody.swift` atualizados). Sem mudança de API pública; nada publicado neste commit.

## 1.0.0-rc.3 (pré-release, 16/12/2026; npm `@ebees/sentomaru-cordova`, dist-tag `next`)

- #749 (dono, 15/12/2026): registro npm, escopo `@ebees`; `private: true` saiu e `publishConfig` é público. Publicado no npm em 16/12/2026 pelo dono (`sdk-wrappers-release.yml`, dist-tag `next`; o npm também deu `latest`, por ser a primeira versão do pacote: instale com a versão explícita ou `@next`).
- G14 (#754, aditivo, nada publicado): pinning da seção `network-pinning` no HTTP nativo do app. Android: `SentomaruNetworkPins.kt` entrou na cópia do `hybrid-core` e no `plugin.xml`, para um `OkHttpClient` de plugin. iOS: `SentomaruHybridPinning` do `SentomaruHybridCore`. O `fetch` da página (WebView) fica fora. Sem dependência nova. Só teste de host (o módulo compila o arquivo; o teste roda no Capacitor); nada em aparelho.
- rc.3: a cópia iOS do SDK ganhou `Verdict.swift` (`scripts/vendor-ios.mjs`). Sem fachada JavaScript.
- #641 (contrato v1.25, aditivo): a cópia iOS de `Refusal.swift` foi regenerada pelo `scripts/vendor-ios.mjs` e passa a ler `challengeKind: "presence_signature"` como `presenceRequired`, como o SDK iOS; `presenceExpected` do app segue como reserva para servidor anterior à v1.25. Sem mudança de API nem de versão. Nada publicado.

## 1.0.0-rc.2 (pré-release, 08/12/2026: só o código-fonte, na tag `v1.0.0-rc.2` de `e-bees-dev/sentomaru-sdk`; pacote não publicado)

- Plano 44 (marca de tela e lista de malware; mudança do contrato `hybrid-bridge-v1`, publicada pela primeira vez nesta rc): `markScreen`, `unmarkScreen` e `updateMalwareList` saíram de `flutterOnly` e entraram na lista de métodos. Fachada: `markScreen(screen, secure?)`, `unmarkScreen(screen)` e `updateMalwareList(json, publicKey)` (bytes). As cópias do núcleo foram regeneradas: `android/hybrid-core` pelo script de vendor (com o novo `ScreenMarks.kt`) e `ios/Sources/SentomaruHybridCore`. No Android, a camada liga a `Activity` do app às marcas compartilhadas do núcleo (`ScreenMarks.shared`) no `initialize` e no `onResume`. Enquanto há uma tela marcada, os toques alimentam `overlay`, `injected_touch` e o `BehaviorMonitor`, e com `secure` (ausente = `true`) a janela ganha `FLAG_SECURE`. A lista assinada é o que o `known_malware` lê; a chave pública passa em Base64 canônico. Id fora de `[a-z_]{1,32}` ou lista recusada é `ConfigurationError`. No iOS, o núcleo confere o id e não faz mais nada, porque o iOS não tem esses detectores. `screen_capture` no Android continua dependendo do `ScreenShield` instalado pelo host. Consultivo, só evidência; nada medido em aparelho.
- Plano 44 (paridade dos detectores de ameaça): `collectSignalsSnapshot` aceita `session`, `screen` e `deviceThreat` (`{ riskyAccessibilityPackages, knownInputMethodPackages }`, as listas do próprio app) e os repassa ao núcleo (também `signalsHeader`); a cópia iOS do núcleo lê `screen`; no Android ligam `location_mock`, `call_active`, `screen_capture`, `screen_shared`, `a11y_risk`, `overlay`, `ime_untrusted`, `synthetic_input` e `known_malware`; no iOS, `call_active` e `screen_shared` (`screen_capture` `UNSUPPORTED`), e `deviceThreat` é ignorado. Ausente = desligado; nenhuma API removida. `overlay` e `injected_touch` ainda dependem da marca de tela, que esta camada não expõe; `screen_capture` no Android só conta com o `ScreenShield` instalado pelo host. Consultivo, só evidência; nada em aparelho.
- Plano 44: a opção `session` dos híbridos e `call_active` no catálogo iOS (1.22.0, `CXCallObserver`, `result=active`); o núcleo híbrido Android lê `deviceThreat` e `screen` no `collectSignalsSnapshot` (só o plugin Flutter os manda por ora). Consultivo, só evidência; nada em aparelho. Nenhuma API removida. A cópia do núcleo (`android/hybrid-core`) foi regenerada pelo script de vendor.
- Os wrappers se nomeiam no `sdkModes.sdk` da inscrição (plano 43, lacuna 8): `sentomaru_android+cordova` e `sentomaru_ios+cordova`. A camada manda `sdkWrapper` no `initialize` (`hybrid-bridge-v1`, `layerArgs`), o app não escolhe o nome e outro valor é `ConfigurationError`. Só informativo: a Prontidão conta as instalações por plataforma (`declaringByPlatform`). Sem mudança de API pública. Nada publicado. Cópias vendidas do núcleo Android e iOS regeneradas.

## 1.0.0-rc.1

Primeira candidata da numeração reiniciada em 22/11/2026 (nada foi publicado em registro público antes). Sem histórico anterior neste arquivo; o que a candidata prova e o que não prova está em `docs/sdk/matriz-sdk-aparelho.md`.

- iOS: plataforma `ios` no `plugin.xml` (cordova-ios 8, SwiftPM), `Package.swift`, fontes Swift do SDK copiadas em `ios/Sources` (`scripts/vendor-ios.mjs`), ação `call` no shim. Provas e limites: `docs/sdk/provas/cordova-ios-2026-11-29.md`.

- Android: `scripts/sbom-gradle-hook.js` (ganchos `after_plugin_install`, `after_platform_add` e `after_prepare`) refaz o plugin CycloneDX do Gradle em `platforms/android`, para o SBOM do app sobreviver a `platform rm/add`. **Desligado por padrão**: para ligar, `<preference name="SENTOMARU_SBOM_GRADLE" value="true" />` no `config.xml` do app. Idempotente; ligado, falha se os arquivos Gradle gerados pelo Cordova tiverem outra forma.

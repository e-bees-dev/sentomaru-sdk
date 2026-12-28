# Changelog

## 1.0.0-rc.6 (pré-release, preparada em 27/12/2026; não publicada)

Candidata: **não vai a cliente externo**. Sobe com o trem alinhado dos SDKs para `1.0.0-rc.6`.

- Plano 44, F1-6 (aditivo, nada publicado): `SnapshotOptions(virtualized = true)` acrescenta `app_virtualized` no Android; no iOS o id volta `unsupported`,
  nunca "limpo". `SnapshotOptions` ganhou um campo no fim: o construtor e o `copy` mudam no binário, **recompile** quem depende do artefato. Nada em aparelho.

## 1.0.0-rc.5 (pré-release, 23/12/2026)

Candidata: **não vai a cliente externo**. Os itens abaixo mudaram desde a `1.0.0-rc.4` publicada (20/12/2026); o que não diz o contrário não foi provado em aparelho físico.

- #914 (só Android, nada publicado; catálogo de sinais 1.27.0): **visibilidade herdada.** O manifesto da biblioteca `signals`
  do SDK Android, que esta ponte embute, ganha no `<queries>` o intent `SENDTO` com `smsto`. Não é permissão nem
  `QUERY_ALL_PACKAGES`, mas o manifesto mesclado do seu app herda a visibilidade de todo app que atende esse intent (os apps de
  SMS e, às vezes, mensageiros), mesmo sem ligar o grupo de ameaça do aparelho. Confira a sua declaração de visibilidade de
  pacotes ao Google Play antes de atualizar. Quem já pede o grupo de ameaça do aparelho (`deviceThreat`) passa a receber o sinal
  `sms_app_untrusted` só por atualizar (peso 0, nenhuma regra padrão). Não provado em emulador nem em aparelho.
- w221-4 (`kmp-api-v1` 1.1, aditivo, nada publicado): `ReattestationCapable` e `ReattestationOutcome` vão para `commonMain` (mesmo pacote, mesma forma). No iOS, `createSentomaruClient(config, context, IosReattestationConfig(challengeUrl, submitUrl, minIntervalSeconds))` liga a reatestação do App Attest pela fachada; todo cliente iOS é `ReattestationCapable` (sem rotas, `InvalidRequest:PARAMS`). `strongBox` é ignorado no iOS e `reattestationDue()` é verdadeiro sempre que há rotas (sem espera local). `SnapshotOptions` ganha `nativeHook` (último campo, padrão `false`): no iOS soma `native_hook_indicated`; no Android é ignorado. Provado no simulador iOS 27.1 (binário de teste Kotlin/Native, 14 testes) e nos testes de host Android; nada com servidor nem em aparelho.
- w220-3a2 (aditivo, só a fachada Swift do iOS, nada publicado): `SentomaruKmpBridge` ganha `initialize(…reattestationChallengeUrl:reattestationSubmitUrl:reattestationMinIntervalSeconds:)`, `reattestationDue`, `reattestIfDue`, `reattest` (tipo `SentomaruKmpReattestation`) e `collectSignalsSnapshot(…nativeHook:)`. O `iosMain` Kotlin passou a chamá-los na w221-4 (abaixo).

## 1.0.0-rc.4 (pré-release, 20/12/2026)

- Sobe com o trem alinhado dos SDKs para `1.0.0-rc.4`. Nada publicado neste commit; quem publica é o dono.
- G14 (#754, aditivo, nada publicado): o `androidMain` compila o `SentomaruNetworkPins` do `sdk/hybrid-core` (seção `network-pinning` num `OkHttpClient`, por exemplo o do motor OkHttp do Ktor). No iOS não há código no KMP: o app usa o `PinnedSessionDelegate` do SDK iOS. Sem dependência nova. Só teste de host do `hybrid-core`; os testes de host do KMP não rodaram nesta data; nada em aparelho.

## 1.0.0-rc.2 (pré-release, 08/12/2026: só o código-fonte, na tag `v1.0.0-rc.2` de `e-bees-dev/sentomaru-sdk`; pacote não publicado)

- Plano 44 (marca de tela e lista de malware; mudança do contrato `hybrid-bridge-v1`, publicada pela primeira vez nesta rc): `markScreen`, `unmarkScreen` e `updateMalwareList` saíram de `flutterOnly` e entraram na lista de métodos. Cliente: `markScreen(screen, secure = true)`, `unmarkScreen(screen)` e `updateMalwareList(json, publicKey: ByteArray)`, com corpo padrão vazio na interface (quem implementa fora do módulo segue compilando). No Android, a camada liga a `Activity` do app às marcas compartilhadas do núcleo (`ScreenMarks.shared`): o app chama `attachSentomaruScreens(activity)` no resume e `detachSentomaruScreens()` no fim. Enquanto há uma tela marcada, os toques alimentam `overlay`, `injected_touch` e o `BehaviorMonitor`, e com `secure` (ausente = `true`) a janela ganha `FLAG_SECURE`. A lista assinada é o que o `known_malware` lê; a chave pública passa em Base64 canônico. Id fora de `[a-z_]{1,32}` ou lista recusada é `ConfigurationError`. No iOS, o núcleo confere o id e não faz mais nada, porque o iOS não tem esses detectores. `screen_capture` no Android continua dependendo do `ScreenShield` instalado pelo host. Consultivo, só evidência; nada medido em aparelho.
- Plano 44 (paridade dos detectores de ameaça): `collectSignalsSnapshot(SnapshotOptions(...))` com `session`, `screen` e `deviceThreat = DeviceThreatSignals(...)` (as listas do próprio app). O Android monta os mesmos grupos e prazos do núcleo híbrido (`location_mock`, `call_active`, `a11y_risk`, `overlay`, `ime_untrusted`, `synthetic_input`, `known_malware`, `screen_capture`, `screen_shared`); o iOS manda `session` e `screen` (`call_active`, `screen_shared`, `screen_capture` `unsupported`) e não manda `deviceThreat`. A forma de dois argumentos continua; o método novo tem corpo padrão na interface, então quem implementa `SentomaruClient` fora do módulo segue compilando. A ponte iOS ganhou `collectSignalsSnapshot(rasp:expectedSignerDigests:session:screen:completion:)`. Sem marca de tela nem `updateMalwareList` nesta camada. Consultivo, só evidência; nada em aparelho.
- Plano 44: a opção `session` dos híbridos e `call_active` no catálogo iOS (1.22.0, `CXCallObserver`, `result=active`); o núcleo híbrido Android lê `deviceThreat` e `screen` no `collectSignalsSnapshot` (só o plugin Flutter os manda por ora). Consultivo, só evidência; nada em aparelho. Nenhuma API removida.
- Os wrappers se nomeiam no `sdkModes.sdk` da inscrição (plano 43, lacuna 8): `sentomaru_android+kmp` (o `toNative()` do Android passa `wrapper = "kmp"` à configuração nativa) e `sentomaru_ios+kmp` (a ponte iOS manda `sdkWrapper` no `initialize`, `hybrid-bridge-v1`, `layerArgs`); o app não escolhe o nome. Só informativo: a Prontidão conta as instalações por plataforma (`declaringByPlatform`). Sem mudança de API pública. Nada publicado.

## 1.0.0-rc.1

Primeira candidata da numeração reiniciada em 22/11/2026 (nada foi publicado em registro público antes). Sem histórico anterior neste arquivo; o que a candidata prova e o que não prova está em `docs/sdk/matriz-sdk-aparelho.md`.

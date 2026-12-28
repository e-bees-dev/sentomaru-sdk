# Sentomaru para Unity

Pacote UPM `com.ebees.sentomaru.unity` (Unity **2022.3 LTS ou superior**, Mono ou IL2CPP, .NET Standard 2.1, C# 9). Distribuição privada: o tarball sai do CI; não há OpenUPM nem `.unitypackage` nesta versão.

**Estado:** candidata `1.0.0-rc.1` (renumerada de `0.1.0-rc.1`, a versão do tarball provado em aparelho; nada foi publicado). **Provado em aparelho com Unity 6000.3.28f1 (IL2CPP, arm64, stripping High):** iPhone 13 (iOS 27.2.1, Xcode 27.1) e um aparelho Android real (JDK 17, NDK r27c). Nos dois: o pacote importa e compila, o app roda sem crash e o `SentomaruSmoke` imprime `initialize`, `state`, `collectSignals` e `collectSignalsSnapshot` OK, com `sessionId` nulo (esperado antes do enroll). **Unity 2022.3 não roda em iOS 27** (ver Limites). **Ainda não provados:** enroll no iOS (App Attest), `SignAsync` contra um ambiente HML, e Unity 2022.3 no Android. Não trate como pronto para um jogo em produção antes dessas provas.

## Instalação

1. Receba `com.ebees.sentomaru.unity-<versão>.tgz` pelo canal privado e confira o SHA-256 informado.
2. *Window > Package Manager > + > Add package from tarball…*
3. Android: o tarball traz o AAR e as bibliotecas de que ele depende em `Runtime/Plugins/Android`. iOS: traz `SentomaruHybridCore.xcframework` (biblioteca estática) em `Runtime/Plugins/iOS`; o post-processor (`Editor/SentomaruIosBuildPostProcessor.cs`) ajusta o projeto Xcode gerado: acrescenta `$(TOOLCHAIN_DIR)/usr/lib/swift/$(PLATFORM_NAME)` a `LIBRARY_SEARCH_PATHS` (main e UnityFramework; sem isso o link falha com `Undefined symbols: __swift_FORCE_LOAD_$_swiftCompatibility56`), sobe `IPHONEOS_DEPLOYMENT_TARGET` para **no mínimo 15.0** (o Unity 2022.3 gera 12.0, que o Xcode atual recusa; valor maior é mantido) e embute as bibliotecas Swift. O aparelho precisa de iOS 15 ou superior.
4. iOS: acrescente à sua conta/perfil a capacidade **App Attest** (entitlement `com.apple.developer.devicecheck.appattest-environment`). O simulador não tem App Attest: o enroll devolve `Unsupported:APP_ATTEST`.

## Requisitos de build

**Android**
- **Minimum API Level 28 ou superior.** As bibliotecas do SDK declaram minSdk 28; o padrão do Unity (25) faz o merge do manifest falhar (`uses-sdk:minSdkVersion 25 cannot be smaller than version 28 declared in library [:sealed-...]`). O pacote não altera a sua configuração: `Editor/SentomaruAndroidBuildCheck.cs` interrompe o build Android antes, com uma mensagem que nomeia o piso. Ajuste em *Project Settings > Player > Android > Other Settings > Minimum API Level*.
- Unity 6.3 exige **NDK r27c** (27.2.12479018) para IL2CPP; o NDK 28 é recusado pelo Unity. JDK 17 para gerar o AAR.
- Só arm64-v8a.

**iOS**: Xcode com o SDK iOS; aparelho com iOS 15 ou superior (o post-processor impõe o deployment target 15.0).

## Uso

```csharp
var sdk = SentomaruUnity.Create();   // thread principal, depois de Application iniciar
await sdk.InitializeAsync("org", "app", "hml", enrollmentUrl, new[] { "api.hml.example" });
var state = await sdk.StateAsync();
// O desafio do seu backend (POST /integrity/challenges) vira um EnrollmentChallenge: uma string nao serve, o nativo recusa.
var desafio = EnrollmentChallenge.FromBackendResponse(challengeId, challenge, attestationChallenge, expiresAt);
var grant = await sdk.EnrollAsync(desafio);
```

Cada método da fachada corresponde a um método de `hybrid-bridge-v1`; nenhum padrão nem retry é acrescentado. Erros são `SentomaruException` com o código estável do contrato (`NotInitialized`, `ConfigurationError`, `Unsupported:APP_ATTEST`, `ChannelError`…).

**Threads.** A chamada nativa bloqueia (até 35 s); o adaptador sempre a roda em thread de pool, nunca na thread de scripts. A fachada não captura o contexto: depois de um `await`, volte à thread principal antes de tocar objetos `UnityEngine` (em `MonoBehaviour` com `async void`, o contexto do Unity já cuida disso).

**Assinatura de requisições.**

```csharp
var request = new UnityWebRequest(url, "POST") { uploadHandler = new UploadHandlerRaw(bytes) };
await SentomaruUnityWebRequest.SignAsync(sdk, request, "operacao");
// envie `request` sem alterar método, URL nem corpo
```

**Sinais do aparelho na requisição.** `SentomaruUnityWebRequest.SignAsync(sdk, request, "operacao", includeSignals: true)` coleta um snapshot, monta o cabeçalho `x-sentomaru-signals` no formato que o servidor valida (o mesmo dos SDKs nativos), assina-o junto da requisição e o envia. Sem isso os sinais não chegam à política. Para montar o valor sozinho: `await sdk.SignalsHeaderAsync(rasp: true)` (em `Sentomaru.Hybrid`; mais de 4096 caracteres é erro, nunca é cortado) e passe-o em `optional` de `SignAsync` sob o nome `SignalsHeader.Name`.

**`rasp: true` precisa do `signals-rasp` no app.** A opção existe na ponte Unity (`SignAsync(..., rasp: true)`, `SignalsHeaderAsync(rasp: true)` e `CollectSignalsSnapshotAsync(rasp: true)`), mas o pacote **não** traz o módulo `signals-rasp` nas bibliotecas de `Runtime/Plugins/Android` (só `core`, `signals`, `sdk` e `sealed`), de propósito: o módulo declara `<queries>` dos pacotes de gerenciadores de root, e isso é escolha do app. Para o `root_artifacts` ver os gerenciadores de root, o app copia `signals-rasp-<versão>.aar` (a mesma versão do SDK nativo, do conjunto Maven assinado) para `Assets/Plugins/Android/`. Sem o módulo os detectores RASP rodam, mas o `root_artifacts` sai parcial (`partial=root_package`, a verificação não rodou), nunca `NOT_DETECTED`. Não tire o `<queries>` do manifesto mesclado (`tools:node="remove"`) mantendo o módulo. O conjunto Maven assinado da 1.0.0-rc.5 não traz o `signals-rasp`; o das versões seguintes à correção traz. Não provado aqui: o AAR copiado para `Assets/Plugins/Android/` num build Unity real (o exemplo `RaspProbe` roda sem ele).

**Coordenada (`x-sentomaru-location`).** O pacote não coleta localização. Se o app passar o cabeçalho em `optional` de `SignAsync`, o SDK nativo o cobre com a assinatura e o devolve entre os cabeçalhos a enviar (integridade em trânsito, nunca prova de lugar; a avaliação registra `GEO_COORDINATE_SIGNED`). Posto direto no `UnityWebRequest`, vai sem assinatura (`GEO_COORDINATE_UNSIGNED`). Passe-o só enquanto o app tiver a permissão e nunca reaproveite um valor anterior. Exige um SDK nativo posterior à frente 2 da issue #507: um anterior recusa (`InvalidRequest:HEADER_NAME`).

**Operações sensíveis e `expectedSignerDigests`.** Se a operação consta em `sensitiveOperations` da política do escopo e a política cita um sinal do cliente que o snapshot não traz, o servidor soma a regra embutida `builtin_sensitive_signals` (challenge, prioridade 0, razão `SIGNALS_MISSING`) e o adaptador responde `401 challenge-required`, sem `challengeKind`. Os três sinais de integridade do app (`app_signer_mismatch`, `installer_class`, `code_integrity`) só entram no snapshot quando o app os pede, e o `app_signer_mismatch` só sai `NOT_DETECTED` num app saudável com a lista `expectedSignerDigests` (`sdk.SignalsHeaderAsync(rasp: true, expectedSignerDigests: ...)`; SHA-256 em hexadecimal do certificado que assina o app; mais de um quando há rotação). Portanto, se a política do escopo cita `app_signer_mismatch` (a regra `rule_deny_app_mismatch` da política do lab cita), um app que não pede esse sinal recebe `401 challenge-required` em toda operação sensível, mesmo num aparelho saudável e com assinatura válida. Operações fora de `sensitiveOperations` não são afetadas; se a política não cita esses sinais, a lista é opcional. Pergunte ao dono do escopo quais sinais a política cita antes de ir para produção. Medido em 28/11/2026 num aparelho Android de teste: sem a lista, as duas operações sensíveis do lab deram `401 challenge-required`; com ela, 200.

**Desafio de enroll.** `EnrollAsync`/`RotateAsync` recebem um `EnrollmentChallenge` (não uma string); `EnrollmentChallenge.FromBackendResponse(...)` mapeia a resposta de `POST /integrity/challenges`.

O SDK nativo não vê o tráfego do `UnityWebRequest`; este helper é o ponto de integração. Assina exatamente `uploadHandler.data` e anexa os cabeçalhos devolvidos. **Não faz pinning de TLS.**

## Plataformas

| Plataforma | Comportamento |
|---|---|
| Android (aparelho) | ponte JNI para `SentomaruTextBridge` |
| iOS (aparelho) | `DllImport("__Internal")` para `sentomaru_call` |
| Editor, WebGL, desktop, consoles | `UnsupportedPlatformNativeSentomaru`: toda chamada falha com `ChannelError` e uma mensagem que nomeia a plataforma. Nada é simulado |

## O que só um Editor Unity (ou um aparelho) prova

Os testes sem Unity cobrem a fachada, o canal de texto, os vetores, o cabeçalho de sinais, `SentomaruCapabilities` e a estrutura do pacote. Só um Editor ou aparelho prova:

- Import, compilação dos asmdefs e *.meta* no Editor (2022.3 e 6000.x), incluindo a execução dos testes de EditMode.
- `AndroidTextTransport` (JNI) e `IosTextTransport` (`DllImport`) em IL2CPP, com *managed stripping* High e o `link.xml`.
- O AAR e o xcframework num build de jogador real; `consumer-rules.pro` sob R8.
- O post-processor Xcode e `SentomaruAndroidBuildCheck`, com versões de Xcode e Gradle diferentes das provadas.
- `SentomaruUnityWebRequest.SignAsync` contra um ambiente HML; enroll no iOS (App Attest); `sealed*` e `reattest*` no Android.
- Unity 2022.3 em iOS anterior ao 27.

## Testes de EditMode e PlayMode

O pacote traz `Tests/Editor` (assembly `Sentomaru.Unity.Tests.Editor`, só Editor, NUnit). O Unity só os compila se o pacote estiver em `testables` do `Packages/manifest.json` do projeto (`"testables": ["com.ebees.sentomaru.unity"]`); depois, *Window > General > Test Runner > EditMode > Run All*. Cobrem as partes sem UnityEngine (adaptador de plataforma sem suporte, `SentomaruCapabilities`, `SentomaruReattestation`, cabeçalhos assinados, piso do iOS e do minSdk). Os mesmos casos rodam sem Unity em `Sentomaru.Hybrid.Unity.Tests`; os de EditMode provam que compilam e se comportam dentro do Editor 2022.3+. **Provado em modo batch: 25 testes de EditMode e 3 de PlayMode (`Tests/Runtime`) passam no Unity 2022.3.62f3 (o piso) e no 6000.3.28f1.** Cobrem o canal de texto inteiro (`sealed*`, reatestação, códigos de erro, os cinco estados de sinal e o cabeçalho `x-sentomaru-signals`) e a assinatura de uma `UnityWebRequest` real; o PlayMode confere o laço do player. Rodam sem aparelho, contra uma camada nativa falsa. Não rodaram em outras versões 2022.3.x nem 6000.x. Em linha de comando: `bash sdk/unity/tools/run_editor_tests.sh --unity <versão> --out <dir>` (no repositório do SDK). Não há testes de PlayMode nem de aparelho no pacote.

## Limites desta versão

- **Unity 2022.3 no iOS 27 (limitação conhecida, não é do Sentomaru):** um app Unity 2022.3.62f3 qualquer, mesmo sem este pacote, termina com SIGTRAP em `UIApplicationEvaluateRuntimeIssueForNoSceneLifecycleAdoption` no iOS 27, que exige o ciclo de vida UIScene. Observado em iPhone 13 com iOS 27.2.1. Nada neste pacote contorna isso; em iOS 27 use uma versão do Unity que adote UIScene (provado com Unity 6000.3.28f1). O piso 2022.3 segue valendo para Android e para iOS anterior ao 27, ainda não provados.
- Sem escudo de tela (`ScreenShieldHost` precisa do `Application.onCreate`, que o Unity não expõe).
- `reattest*` e `sealed*`: a fachada `SentomaruSdk` os expõe (contrato `hybrid-bridge-v1`), mas só o Android nativo os implementa; no iOS devolvem `Unimplemented`. `SentomaruCapabilities.IsSupportedOnRuntimePlatform(Application.platform.ToString(), "sealedLoad")` diz antes da chamada. Nenhum dos dois foi provado em aparelho pelo Unity. `SentomaruReattestation.RunIfDueAsync(sdk, Application.platform.ToString())` reatesta só se o lado nativo disser que é devido e não faz nada (sem exceção) onde não há `reattest*`; o resultado é `Unsupported`, `NotDue` ou `Ran` com a resposta nativa.
- **Android: `androidx` vem do Unity; a stdlib do Kotlin vem do Maven.** O projeto Gradle do Unity 6.3 já depende de `androidx.appcompat:appcompat:1.6.1`, que traz `kotlin-stdlib` 1.7.10. O conjunto de bibliotecas do pacote (`collectUnityLibs`) por isso **não leva** `androidx.*` (exceto `security-crypto`) nem um jar de `kotlin-stdlib`: cópias lado a lado quebram o build ("Namespace ... is used in multiple modules", "Duplicate class kotlin.*"). Já o Unity 2022.3 não declara nenhum `androidx` no projeto Gradle, então uma biblioteca `androidx` copiada que dependa de outra quebra lá em execução. Por isso `androidx.biometric` (do `txSign`, que o Unity ainda não expõe) fica fora do pacote. Como as bibliotecas do SDK foram compiladas com Kotlin 2.2 e precisam de `kotlin.enums.EnumEntriesKt` (Kotlin 1.8.20 ou mais novo), a 1.7.10 do Unity **derrubava o app no `initialize`** (visto num aparelho Android 15 com Unity 6000.3.28f1, 28/11/2026). Por isso o pacote traz uma etapa de Editor (`SentomaruAndroidGradlePatch`, `IPostGenerateGradleAndroidProject`) que acrescenta `org.jetbrains.kotlin:kotlin-stdlib:2.2.20` ao projeto Gradle gerado: o Gradle passa a resolver uma stdlib só, a mais nova. O Editor registra no log de build o que mudou (`[Sentomaru] added implementation ...` com o arquivo editado; ou "already has" quando a etapa já tinha rodado; ou um aviso quando o `build.gradle` gerado já declara um `kotlin-stdlib`, caso em que nada é acrescentado e a versão dele precisa ser 1.8.20 ou mais nova). A etapa só enxerga o `build.gradle` do módulo `unityLibrary`: uma stdlib declarada em outro módulo (por exemplo um template Gradle seu) não é vista, e o Gradle resolve a mais nova das duas. **Para desligar** (o app já traz `kotlin-stdlib` 1.8.20 ou mais nova): acrescente o define de scripting `SENTOMARU_NO_KOTLIN_STDLIB_PATCH` em Player Settings > Other Settings > Scripting Define Symbols (Android); o log diz que a etapa está desligada e o projeto Gradle fica intacto. **O padrão é ligado**, porque sem a stdlib nova o SDK derruba o app no `initialize`. **O build do jogador precisa alcançar o Maven Central** (o projeto Gradle do Unity já o declara). Provado em aparelho com a etapa (build de desenvolvimento, Android 15, Unity 6000.3.28f1): `initialize`, sinais, enroll, renovação, rotação, requisição assinada e a rodada de eventos das políticas. O `applicationId` do seu app tem de ser o declarado no seu escopo no Sentomaru. No Unity 2022.3.62f3 (AGP 7.4.2) o pacote fixa `androidx.security:security-crypto` em 1.1.0-alpha06, versão alpha, porque a 1.1.0 exige AGP 8.1.1; o lab rodou em aparelho com 2022.3.62f3 e 6000.3.28f1 depois da fixação (build release). A dependência consta no SBOM como externa ao tarball.
- Sem pinning de TLS; sem proteção do binário do jogo; sem anti-cheat. Os sinais são `client_observed` e evadíveis; o SDK não decide "seguro/inseguro".
- Só arm64-v8a está no escopo do rc.1 (decidido); armv7 fica como adendo de desenho. As bibliotecas do pacote são Java/Kotlin, sem `.so`: nada no tarball nem no `SentomaruAndroidBuildCheck` impede um build armv7, que **não foi verificado** e não é suportado.
- `link.xml` preserva `Sentomaru.Hybrid` e `Sentomaru.Unity` contra o *managed stripping*; a regra do lado Java está em `consumer-rules.pro` do AAR. Ambos não foram provados em IL2CPP/*High*.

## Exemplos

O repositório traz também `sdk/unity/example` (projeto mínimo copiável, com `README.md` e o build de um APK de debug em modo batch).

*Package Manager > Sentomaru > Samples > Integration* importa o caminho mínimo de um jogo (`initialize`, `state`, enroll com desafio do seu backend, uma requisição assinada, classes de erro); veja o `README.md` do exemplo. Compila no Unity 6000.3.28f1 junto com os outros exemplos; não foi executado (sem cena e sem aparelho).

*Package Manager > Sentomaru > Samples > Event lab* importa o laboratório de eventos: abertura com o logo e um botão por evento (ciclo de vida, sinais, requisições assinadas, eventos das políticas E01 a E15). Só HML; a configuração vem de um `lab-config.json` local, fora do repositório (`lab-config.example.json` mostra os campos).



*Package Manager > Sentomaru > Samples > Minimal smoke* importa `SentomaruSmoke`: roda `initialize`, `state`, `collectSignals`, `collectSignalsSnapshot` e `sessionId`, registrando só nome do método e resultado (nunca valor de sinal, `sessionId` ou chave).

## Limite do RASP no emulador

Depurador conectado (`jdwp_connected`) não provado no emulador; ver L57 para os itens de aparelho real.

Desde a w202 (14/12/2026) a fachada C# expõe o sinal nativo do Android tipado: `SignalsReader.ReadDebuggerAttached(snapshot.Find("debugger_attached"))` devolve `JdwpConnected` e `JdwpWaiting` (`true`, `false` ou `null` quando a chamada não rodou, com o código em `NotMeasured`). A prova é só a cadeia de vetores Kotlin para C# (`contracts/sdk/hybrid-bridge-v1-vectors.json`, seção `debuggerAttached`), sem emulador nem aparelho; o sinal segue `client_observed` e evadível, e não vê depurador nativo.

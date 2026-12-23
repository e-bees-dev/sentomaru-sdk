# sentomaru_flutter

Plugin Flutter do Sentomaru para Android e, desde 0.18.0, iOS: assinatura RFC 9421 nativa (SDK Android; no iOS, o SDK Swift de `sdk/ios`) e interceptor Dio. Sem Pigeon. Mudanças incompatíveis e migração em `CHANGELOG.md`; uso em `sdk/flutter/README.md`.

> **Ponto único (app e backend): o sujeito e o tenant que o app envia nunca são o fator de decisão.** O backend os
> deriva da própria sessão autenticada (ou os revalida contra ela) no desafio, na inscrição e em cada operação
> protegida; um tenant lido do armazenamento local ou de um padrão de build não identifica ninguém. O adaptador
> Sentomaru.AspNetCore 4.x recusa com 403 `caller-context-missing` um chamador que a sessão não identifica (guia de
> integração, `docs/api/INTEGRATION_GUIDE.md` §3; issues #142 e #143).

## Garantia de inscrição portátil: `ensureEnrolled` (0.20.0-rc.7, D-W-port)

Decisão de projeto (11/11/2026): a lógica de "garantir a inscrição" que cada app reimplementava (reaproveitar a
instalação, rotacionar depois de uma atualização do app, reinscrever só quando necessário) passa a morar no SDK.
`SentomaruEnrollmentAssurance` é essa lógica, portada de um app consumidor (`sentomaru_service.dart`,
`sentomaru_app_update.dart`) e generalizada: em vez de um `Dio`/endpoint fixos, o app passa um
`SentomaruChallengeProvider` (`Future<EnrollmentChallenge> Function(String subject, String tenant)`) que busca um
desafio novo no próprio backend.

```dart
final client = SentomaruClient();
await client.initialize(config); // continua sendo o primeiro passo do app, como hoje
final assurance = SentomaruEnrollmentAssurance(client: client);

final result = await assurance.ensureEnrolled(
  subject: user.id,
  tenant: user.tenantId,
  challengeProvider: (subject, tenant) => myBackend.fetchSentomaruChallenge(subject, tenant),
);
if (!result.current) return; // uma chamada mais nova (outro usuário/tenant) já venceu; não vincule nada com esta
final sessionId = result.sessionId ?? await client.sessionId(); // null = nada mudou, a sessão ativa já é a certa
```

**O que `ensureEnrolled` decide por conta própria**, sem o app reimplementar nada disso:

* **Reaproveita** a instalação quando o plugin diz `enrolled` **e** o principal guardado (hash de
  `subject\u0000tenant`, nunca o dado em claro) bate com o chamador atual.
* **Rotaciona** a chave em vez de reinscrever quando o app foi atualizado (D-04b/D-04d): mesma instalação no
  servidor (código, nome, tags, suspensão preservados). Se o servidor recusar a rotação
  (`reenrollmentRefused`), reinscreve do zero com um desafio novo — nunca reaproveita o desafio recusado.
  Qualquer outra falha na checagem de atualização só é ignorada: a chave atual continua assinando e a próxima
  chamada tenta de novo.
* **Reinscreve** (`reset` + `enroll`) nos demais casos: sem inscrição, chave invalidada pela plataforma,
  principal ausente (instalação de antes deste contrato) ou de outro sujeito/tenant. O desafio é pedido **antes**
  do `reset`: uma falha de rede não apaga uma inscrição que ainda vale.
* **Serializa chamadas concorrentes** — login seguido de troca de usuário/tenant nunca inscreve o chamador antigo
  por cima do novo (`result.current == false` para quem perdeu).
* **Guarda o principal por conta própria** (`SentomaruPrincipalStore`, Keychain/Keystore via
  `flutter_secure_storage` com uma cópia de reserva em `SharedPreferences`): no Android o armazenamento
  criptografado pode perder a chave ou falhar na decifragem, e sem a cópia isso parecia "outro chamador" e
  recriava a instalação no servidor a cada perda (o bug ported: 3 instalações vivas do mesmo usuário em 2,5 h em
  produção). A cópia nunca autoriza nada por si: só vale junto com o plugin também dizendo `enrolled`. **O app não
  guarda mais nada:** nem o principal, nem o `sessionId` (já é nativo — chame `client.sessionId()`).
* **Esquece a reinstalação no iOS** por conta própria (antes disto era responsabilidade do app, documentada aqui
  mesmo): a cada chamada confere um marcador em `SharedPreferences` e, ausente, apaga o principal e chama
  `reset()` antes de decidir — sem isso o Keychain sobrevivendo à desinstalação faria o app achar que uma
  instalação (e a chave do App Attest) antiga ainda vale.
* `reenrollReasons` (`Stream<SentomaruReenrollReason>`): um evento a cada inscrição ou reinscrição (nunca num
  simples reaproveitamento), sem sujeito, tenant nem qualquer dado pessoal — seguro para log ou métrica.
* `forgetInstallation()`: a instalação foi revogada no servidor (ou é um "sair de todos os aparelhos" do próprio
  app); a próxima `ensureEnrolled` inscreve do zero, com atestação nova.

**Migrando um app que já tinha essa lógica (como um app consumidor):** troque a leitura/escrita do seu próprio
armazenamento do principal e do `sessionId`, e as chamadas diretas a `state()`/`reset()`/`enroll()`/`rotate()`/
`reenrollmentReason()` em volta disso, por uma instância de `SentomaruEnrollmentAssurance` e uma chamada a
`ensureEnrolled`. Se o app já guardava o principal em algum lugar seu (como esse app guardava), passe
`legacyPrincipal` (`Future<String?> Function()`) lendo esse valor antigo: consultado só quando o armazenamento do
próprio SDK estiver vazio e a instalação já estiver `enrolled`, evita que a troca de versão force uma reinscrição
de toda instalação existente. Sem isso, a primeira chamada depois de atualizar o SDK reinscreve uma vez (custo
único, não repetido).

**Fora do alcance desta versão** (decisão de não fazer, não lacuna descoberta depois): o gate de hardware ausente
que alguns apps checavam antes de gastar um desafio em rede (iOS sem App Attest) — `enroll`/`rotate` já recusam
nativamente com `SentomaruErrorCode.unsupported` sem criar nem enviar nada, então o único custo de não portar esse
atalho é um desafio de rede a mais num aparelho que de qualquer forma nunca vai inscrever; o gancho
`onEnrollmentRequired` que alguns apps ligavam a `sign`/`renewSession` para disparar uma reinscrição assim que o
servidor exige uma (continua sendo o app que decide quando chamar `ensureEnrolled`, este contrato só decide o que
fazer quando chamado); e qualquer telemetria de "aparelho suportado" (específica de cada app).

**Provado:** `test/enrollment_assurance_test.dart`, com um canal de plataforma falso (`SentomaruFlutterPlatform`)
e armazenamento seguro falso — todas as decisões acima, concorrência, timeout da rotação em segundo plano,
recusa de rotação, o gancho de migração e o guarda do iOS. **Não provado:** aparelho real, servidor real, e a
troca efetiva de um app para esta API (fora deste SDK).

## Mensagem ao usuário final: `SentomaruUserMessage` (`sdk-user-message-v1`)

Os códigos de erro antigos não mudam (desde 1.0.0-rc.1 o enum ganha `keyUnavailable` e `storageUnavailable`, no fim: `KeyUnavailable` e `StorageUnavailable` da plataforma, antes `unknown`, com a mesma situação `attestation_failed` de `keyInvalidated`; `SentomaruException.nativeCode` traz o token dos que o enum ainda não nomeia); o plugin só acrescenta o texto que o app pode mostrar quando uma operação fica bloqueada: chave `critical_operations_blocked`, em `pt-BR`, `en` e `es`, sem código, motivo nem detalhe de detecção.

```dart
try { await sentomaru.renewSession(); } on SentomaruException catch (e) {
  final text = e.userMessage(locale: 'pt-BR');                          // null: não é bloqueio, o app decide
  final custom = e.userMessage(locale: 'en', overrides: {'en': 'App text.'});   // sobrescrita por idioma
}
```

`pt*` resolve para `pt-BR`, `es*` para `es`, qualquer outro idioma para `en`; texto de sobrescrita vazio é ignorado. Contrato: `contracts/sdk/user-message-v1.md`. Quais códigos são bloqueio (4 situações: `attestation_failed`, `enrollment_pending`, `unavailable`, `verification_denied`): mapa completo em `contracts/sdk/user-message-vectors-v1.json` (`mobileCodes.map`).

## iOS (0.18.0; sinais desde 0.19.0; sem prova em aparelho)

O lado iOS responde o mesmo canal `sentomaru_flutter` que o Android, sobre o SDK Swift de `sdk/ios`: a mesma
API Dart, sem parâmetro novo. O pod (`ios/sentomaru_flutter.podspec`, CocoaPods, iOS 15+) compila os fontes do SDK por
links simbólicos para `sdk/ios/Sources` do mesmo checkout; a dependência por pub `git:` (com `path:
sdk/flutter/sentomaru_flutter`) já traz o repositório inteiro. Os links apontam para fora da raiz do pacote: publicar o
plugin de outro jeito (pub.dev, servidor de pacotes, cópia só da pasta do plugin) exige copiar os fontes de
`sdk/ios/Sources` para dentro do pacote antes. Sem pod de terceiro, sem binário, sem Swift Package
Manager por enquanto (o Flutter 3.41.9 usa CocoaPods por padrão; com SwiftPM ligado no app, o
Flutter cai no CocoaPods para plugin sem `Package.swift`, o que não foi testado aqui).

**Requisitos do app iOS:**

- Alvo mínimo iOS 15.0 (`platform :ios, '15.0'` no `Podfile`).
- Capability **App Attest** no App ID e, no `Runner.entitlements`, a chave
  `com.apple.developer.devicecheck.appattest-environment` com o **mesmo ambiente do escopo** no servidor
  (`apple_attest_environment`): `development` num build instalado pelo Xcode, `production` no TestFlight e na App
  Store. Ambiente trocado = inscrição recusada (`aaguid_env_mismatch`). O ambiente vem do entitlement no build; por
  isso não há parâmetro `appAttestEnvironment` no Dart.
- O escopo precisa de `apple_app_id` (`TeamID.bundleID`) igual ao app (Console).

**O que muda no iOS** (o resto é igual ao Android):

| Chamada | iOS |
|---|---|
| `initialize` | `playIntegrityCloudProjectNumber` e as rotas de reatestação são ignorados; um segundo `initialize` do mesmo escopo com outra `allowedHosts`, `renewalUrl` ou carência é recusado (`invalidRequest`, o SDK guarda um cliente por escopo no processo); a configuração anterior continua valendo. Outra `enrollmentUrl` é outro escopo para o SDK (outro registro no Keychain) e cria outro cliente |
| `enroll`, `rotate` | chave da requisição no Secure Enclave, atestada por App Attest; Keychain `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, não sincronizável; `strongBox` ignorado; `requiresHardware: true` recusado antes de criar chave (`invalidRequest`): uma instalação App Attest é `device_attested`, nunca `hardware` (o servidor recusaria com 422) |
| sem App Attest ou sem Secure Enclave (simulador, aparelho sem suporte, app sem a capability) | `SentomaruErrorCode.unsupported`, `details` `Unsupported:APP_ATTEST` ou `Unsupported:SECURE_ENCLAVE`; nada criado nem enviado; nunca há inscrição sem atestação |
| `sign`, `renewSession`, interceptor Dio | iguais; a renovação leva a asserção App Attest no corpo; asserção recusada ou chave App Attest inválida = `enrollmentRequired` (o app faz `reset` + `enroll`) |
| `reenrollmentReason` | sempre `null` (a atestação da Apple não traz a versão do app) |
| `collectSignals`, `collectSignalsSnapshot` | desde 0.19.0 as seis capacidades do catálogo 1.0.0 pelo SDK Swift: `debug_attached` por `P_TRACED`, `emulator_detected` `detected` no simulador, `root_indicated` por indícios de jailbreak só no aparelho, guardados 60 s (`unknown` no simulador e num Mac), `app_signing_digest` `unsupported`, `installer_source` `unknown`, `os_version`; com `rasp`/`appIntegrity`, os ids RASP e de integridade do app `UNSUPPORTED`. Antes, lista vazia (operação sensível saía `challenge` por `SIGNALS_MISSING`). Detalhes em `sdk/ios/README.md`, "Sinais" |
| `reattestIfDue`, `reattest` | `ReattestationUnsupported` (sem chamar o canal) |
| `signalEvents` | eventos `signal` só dos três ids de base (`root_indicated`, `debug_attached`, `emulator_detected`), pelo `EventChannel` `sentomaru_flutter/signal_events`, vindos das coletas que o app já faz (`signalEventsSupported` verdadeiro); códigos fixos (`jb_path`, `sandbox_write`, `hooking_library`, `debugger_connected`, `partial`), sem caminho nem texto. Só lógica: não provado em aparelho. `server_response` continua |
| `SentomaruSealed` | desde o #753 (não lançado), lê o que `sentomaru seal-ios --flutter` selou no build do Xcode (vínculo `CFBundleIdentifier` + `CFBundleVersion` inteiro, escolhido pelo dono em 15/12/2026); mesmos códigos do Android; só Simulator, nada em iPhone. Ver "Leitura de assets selados" |
| `addSentomaruPinning` | não suportado (como antes) |
| argumento de tipo errado no canal (corpo que não é bytes, expiração não numérica) | `invalidRequest` (`InvalidRequest:PARAMS`); no Android, `channelError`. Só acontece com chamada direta ao canal, não pela API Dart |
| ordem das chamadas | uma fila por engine, na ordem de chegada, uma de cada vez (como o executor do Android): `sign` renova e assina sem nada no meio; de dois `initialize` aceitos, vale o último. Respondem na hora, antes das chamadas já na fila: `ConfigurationError` da validação dos argumentos de `initialize`, `scaffoldInfo` e método não implementado; `collectSignals` e `collectSignalsSnapshot` rodam fora da fila e da thread principal (não leem estado do cliente) |

Desinstalar o app não apaga o Keychain no iOS: reinstalado, o app pode achar a instalação anterior. Usando
`SentomaruEnrollmentAssurance` (0.20.0-rc.7, acima) isto já é tratado por conta própria. Chamando `enroll`/`reset` direto
(sem `ensureEnrolled`), continua sendo responsabilidade do app: chame `reset()` na primeira execução (marcador em
`SharedPreferences`/`UserDefaults`, que a desinstalação apaga).

**Provado:** testes do lado iOS no simulador (`sample/ios/RunnerTests`, cliente do SDK com chaves em software, App
Attest e servidor falsos), testes Dart e `flutter build ios --no-codesign` do `sample/`. **Não provado:** iPhone,
Secure Enclave e Keychain reais pelo plugin, App Attest real pelo plugin, inscrição e renovação contra o servidor.

No CI, o job `flutter-plugin-ios` (runner `ios-pr` do Mac mini, só em PR) roda quando o PR mexe no lado iOS do plugin,
no `lib/`, nos testes `test/ios_*`, no Dart ou no `pubspec.yaml` do `sample/`, ou no `sdk/ios`. Mudança só nos jobs
`sdk-ios`/`flutter-plugin-ios` do `ci.yml` não dispara o filtro (todo PR que mexe no `ci.yml` esperaria o Mac): prove-a
com `workflow_dispatch` da branch do PR (`gh workflow run ci.yml --ref <branch>`).

## Cadência de toque para o Fraud (opt-in, desligado, F-04e; desde a 1.0.0-rc.2)

`SentomaruBehaviorMonitor` (Dart puro, sem canal nem permissão) calcula, no aparelho, agregados de cadência e pressão dos toques **das telas que o
app marca** e os entrega ao app (`snapshot()` e `toJson()`); o plugin não envia nada. Desligado por padrão: sem
`SentomaruBehaviorMonitor.shared.enable()` nada é guardado. Envolva a tela marcada em `SentomaruBehaviorRegion` (um `Listener` translúcido: só
toque e caneta, nunca mouse; não muda nenhum gesto) e ponha o JSON em `behaviorSignals` da avaliação do Fraud, no seu backend.

```dart
SentomaruBehaviorMonitor.shared.enable(); // da configuração do app, com o aviso de privacidade em dia
// na tela de login:
SentomaruBehaviorRegion(child: LoginForm());
// ao enviar a operação:
final aggregate = SentomaruBehaviorMonitor.shared.snapshot(); // null com menos de 10 intervalos
final behaviorSignals = aggregate?.toJson();
```

Guarda só o intervalo e a pressão de cada toque, em memória, no máximo 64, numa janela de 5 min; sem coordenada, texto, id nem hora absoluta.
Se o aparelho não informa pressão, `touchPressureVariance` sai do JSON em vez de ir como zero. É dado comportamental (aviso de privacidade do
app), evidência consultiva em modo observe, nunca motivo único de negação, e fraca contra automação com jitter e contra tecnologia assistiva.
Não coleta entrada injetada nem automação de acessibilidade. Sem prova em aparelho; mesmo vetor do Android e do iOS.

## Coordenada para a regra geográfica (opt-in)

Desligada por padrão. `dio.addSentomaru(client, location: SentomaruLocationSharing(minhaFonte))` faz as operações assinadas levarem o cabeçalho `x-sentomaru-location` (até 128 bytes). O plugin **não tem código nativo de localização**: `minhaFonte` é do app (última posição que ele já lê, só com a permissão; `null` sem ela). O plugin nunca pede nem declara a permissão. O cabeçalho entra no `Signature-Input` quando presente (integridade em trânsito, não prova de lugar) e a localização simulada não é detectada pelo servidor. O backend do integrador também deve mandar `clientCountry`. Sem prova em aparelho. Documentação completa, aviso de privacidade modelo e limites: o guia de localização do SDK (entregue com a documentação do integrador).

## Assinatura de rede numa linha (0.8.0)

`dio.addSentomaru(client, routes: SentomaruRoutes.fromProfileSection(perfil['controls']['network-signing']))` (ou
`SentomaruRoutes(hosts: [...], routes: [SentomaruRoute('/v1/pedidos/*', 'concluir_pedido')])`): requisição sem
operação declarada cujo host e caminho casam com uma rota é assinada como essa operação. Operação declarada prevalece;
rota em host fora de `allowedHosts` → `hostNotAllowed`; antes do `initialize` → `notInitialized`; nunca sai sem
assinatura. A tabela vale na requisição do app, não num salto de redirecionamento. Regras em
`contracts/sdk/sdk-api-v1.md` §4 (a primeira rota que casa vence; porta ignorada; host com ponto final recusado; a
instalação recusa `hosts` fora de `allowedHosts` quando o cliente já está inicializado). A regra R8 do plugin mantém o
nome de `SentomaruFlutterPlugin`, que a CLI procura no DEX do app (prova que o plugin está linkado, não que a linha
foi chamada). A evidência em aparelho é só Android/OkHttp; o Dio tem só testes unitários e de transporte real em loopback, sem aparelho.

## Snapshot de sinais e sinais RASP (0.12.0)

```dart
final snapshot = await client.collectSignalsSnapshot();            // as seis capacidades de collectSignals()
final rasp = await client.collectSignalsSnapshot(rasp: true);      // + as seis RASP (desde o catálogo 1.3.0), por opção
await dio.post(url, data: body, options: Options(headers: {
  'x-sentomaru-operation': 'concluir_demanda',
  'x-sentomaru-signals': snapshot.toJson(), // o interceptor codifica e assina o cabeçalho (H3)
}));
```

O plugin monta o JSON do snapshot (`signals-observation-schema-v1.json`): `catalogVersion` do catálogo
(`SentomaruSignalsCatalog.version`: 1.7.0 no código atual, 1.3.0 no 0.12.0 publicado), `collectedAt` e `durationMs` medidos pelo coletor nativo, estado no
nome do servidor (`NOT_DETECTED`), `source` `client_observed`, instantes em UTC e `detail` como texto (valor nulo
omitido). As capacidades `server_verified` do catálogo (`play_integrity_failed`, `build_unregistered`, `app_identity_mismatch`) nunca saem do
app. `collectSignals()` sem argumento não mudou (as seis antigas, mesma lista e mesmo canal).

`rasp: true` acrescenta `debugger_attached`, `app_debuggable`, `dev_settings_enabled`, `root_artifacts`,
`emulator_indicated` e `hook_framework_java`, coletados fora da thread principal com prazo por coleta
(`SignalsCollector.RASP_DEADLINE_MS`, 100 ms, medido em aparelho): o detector que estoura vem `UNKNOWN` `timeout`. Os
sinais são declarados pelo app e evadíveis (Frida, LSPosed ou root oculto podem forjar o valor antes da assinatura);
`NOT_DETECTED` é "não detectado nesta coleta", nunca "ambiente limpo". Nenhuma política padrão usa esses ids.

**`signals-rasp` é do app, não do plugin.** O plugin não depende de `br.com.ebees.sentomaru:signals-rasp` (o artefato
que traz o `<queries>` dos gerenciadores de root), então o manifesto mesclado de quem só atualiza o plugin não ganha
`<queries>`. Para a checagem de pacotes do `root_artifacts`, o app declara o artefato no próprio Android:

```kotlin
// android/app/build.gradle.kts
dependencies { implementation("br.com.ebees.sentomaru:signals-rasp:1.0.0-rc.5") }
```

Sem ele a checagem não roda e `root_artifacts` nunca dá `NOT_DETECTED` (`UNKNOWN` com `partial=root_package`, ou
`DETECTED` por outro indício). No iOS, desde 0.19.0, o snapshot vem do lado nativo (SDK Swift) com as seis
capacidades do catálogo 1.0.0 observadas no iOS; `rasp: true` acrescenta os seis ids RASP como `UNSUPPORTED` (não há
checagem iOS para eles). Até 0.18.0 o Dart respondia sem chamar o canal: sem `rasp`, snapshot vazio.

## Detectores de ameaça e telas marcadas (Android, plano 44; desde a 1.0.0-rc.2, provados em aparelho em 08/12/2026)

Opt-in, consultivo, só evidência para o servidor (`client_observed`, evadível). Nada aqui decide no app.

```dart
// Ao abrir a rota de pagamento:
await client.markScreen('checkout');           // toques aos monitores; FLAG_SECURE (secure: true é o padrão)
final snap = await client.collectSignalsSnapshot(
  deviceThreat: DeviceThreatSignals(riskyAccessibilityPackages: const []),  // listas do app; vazias é o seguro
  screen: true,
  session: true,
);
// Ao fechar a rota:
await client.unmarkScreen('checkout');
```

- `overlay` e `synthetic_input` contam só toques de tela marcada; a primeira marca liga o `BehaviorMonitor` (cadência,
  `injectedInputDetected`, `accessibilityAutomationActive`). O plugin lê o toque por um `Window.Callback` que delega tudo ao
  da Activity: o toque sempre chega ao Flutter.
- `known_malware` lê a lista dada a `updateMalwareList(json, chaveX509)`; sem lista, `UNKNOWN` `no_reference`.
- `screen_capture` precisa do `ScreenShield` do SDK instalado pelo host **antes** do `onCreate` da Activity, e das
  permissões `DETECT_SCREEN_CAPTURE`/`DETECT_SCREEN_RECORDING` no manifesto do app:
  `ScreenShieldHost.install(application, arrayOf(MainActivity::class.java.name), "marked")`.
  O `ScreenShield` põe `FLAG_SECURE` na Activity inteira ao criá-la; num app Flutter (uma Activity para todas as rotas) o
  host tira o flag logo depois do `super.onCreate` e deixa o `markScreen` pôr e tirar por rota, como a Loja Aurora faz.
- No iOS (`#710`): `markScreen` e `unmarkScreen` atuam com contagem por tela (marcar duas vezes e desmarcar uma mantém a proteção; desmarcar de novo libera). O iOS **não bloqueia** o gesto de captura como o `FLAG_SECURE` do Android: com `secure: true` (padrão), o SDK oculta o conteúdo da janela em capturas de tela e gravações mantendo toques, rolagem e teclado, e cobre a miniatura no seletor de apps; a captura ativa (`UIScreen.isCaptured`) sai no sinal `screen_shared` quando `screen: true`. `updateMalwareList` não faz nada e `deviceThreat` é ignorado no iOS.

### Atualizar a lista de malware conhecido no Android (#733)

Inicialize o cliente com o ambiente do app (`hml` ou `prod`) e chame `refreshMalwareList` antes da primeira coleta
de `known_malware`. O SDK escolhe as chaves confiáveis desse ambiente, revalida a lista salva e consulta o relay
somente se passaram 24 horas desde a última tentativa. A última referência verificada é preservada em caso de lista
ausente ou falha de rede. Cada entrada vence individualmente. Sem entradas em vigor, o detector responde
`UNKNOWN/no_reference`. A lista e o horário da última tentativa ficam no armazenamento privado, fora do backup Android.

#### Backend ASP.NET Core

Use a configuração existente de `AddSentomaruClient`, com o escopo e a credencial workload `consumer` do Shield.
Na aplicação com autenticação configurada, adicione o relay depois de registrar o cliente. A rota exige autorização.

```csharp
builder.Services.AddSentomaruMalwareListRelay();
// Após Build() e a configuração do pipeline de autenticação/autorização do app:
app.MapSentomaruMalwareListRelay("/mobile/malware-list");
```

O relay devolve `200` com o JSON assinado, `404` sem corpo quando a publicação está ausente e `503` nas demais
falhas de upstream. O cache privado respeita o `max-age` do upstream até 300 segundos. O limite de 512 KiB também
se aplica a respostas sem `Content-Length`. A credencial workload fica no servidor.

#### App Flutter

O exemplo usa a instância Dio já autenticada no backend do app (`api`). Importe `dart:convert`, `dart:typed_data`,
`package:dio/dio.dart` e `package:sentomaru_flutter/sentomaru_flutter.dart`.

```dart
final status = await client.refreshMalwareList(() async {
  final response = await api.get<ResponseBody>(
    '/mobile/malware-list',
    options: Options(
      responseType: ResponseType.stream,
      receiveTimeout: const Duration(seconds: 5),
      validateStatus: (code) => code == 200 || code == 404,
    ),
  );
  final stream = response.data!.stream;
  if (response.statusCode == 404) {
    await stream.listen(null).cancel();
    return null;
  }
  final bytes = BytesBuilder(copy: false);
  await for (final chunk in stream) {
    if (chunk.length > 512 * 1024 - bytes.length) {
      throw const FormatException('malware-list-size');
    }
    bytes.add(chunk);
  }
  return utf8.decode(bytes.takeBytes());
});
```

Se a chamada ocorrer antes de `initialize`, informe `environment: 'hml'` ou `environment: 'prod'`. Para publicadores
customizados que usam o formato v1, passe `publicKeyX509` a partir da sua configuração confiável. Use um ambiente por
instalação e uma forma de gerenciamento da lista. `updateMalwareList` continua disponível para integradores que mantêm
a rede e o armazenamento próprios.

`malwareListStatus()` consulta o estado em memória. `loaded` indica que há entrada em vigor, `entries` conta entradas em
vigor e `expiresAt` indica quando vence a última entrada da lista verificada. `lastError` é um código fixo registrado no
processo. Fora do Android, o SDK retorna `supported: false` sem chamar o fetcher.

## Integridade do app e reatestação por opção (0.13.0)

```dart
// Sinais: a lista é do app (SHA-256 de cada certificado aceito; com Play App Signing, o do Google).
final snapshot = await client.collectSignalsSnapshot(
    appIntegrity: AppIntegritySignals(expectedSignerDigests: [certificadoSha256]));
// iOS (#816): sem referência, `bundle_integrity` não vê app reassinado com pacote coerente. Informe os valores do app:
//   AppIntegritySignals(expectedSignerDigests: [...], expectedIosBundleId: 'br.com.exemplo.app', expectedIosTeamId: 'ABCDE12345')
// Só com `rasp: true` e só no iOS; consultivo, declarado pelo app e evadível.

// Reatestação: rotas públicas do consumidor que repassam para a API (the Sentomaru re-attestation API contract).
await client.initialize(SentomaruConfig(/* ... */ reattestation: SentomaruReattestationConfig(
    challengeUrl: 'https://api.example/reattest/challenge', submitUrl: 'https://api.example/reattest')));
await client.renewSession();
switch (await client.reattestIfDue()) {
  case ReattestationCompleted(:final result): log(result.buildMatchState); // consultivo
  case ReattestationNotNow(:final retryAfter): agendar(retryAfter);          // nunca em laço
  case ReattestationRefused(:final code): log(code);                         // ex.: reattestation-disabled
  case ReattestationUnsupported(): break;                                    // iOS
}
```

**Sinais.** `appIntegrity` acrescenta, depois das outras, `app_signer_mismatch`, `installer_class` e `code_integrity`
(catálogo 1.5.0, `SignalsCollector.appIntegrityDetectors` no Android). **Prazo:** sem `rasp` a coleta continua sem
prazo, como no 0.12.0, e as seis antigas nunca dão `UNKNOWN timeout` por causa da opção. Os três novos se limitam
sozinhos: o `code_integrity` espera no máximo 15 ms pelo hash. Com `rasp`, o prazo passa a 135 ms
(`RASP_DEADLINE_MS + APP_INTEGRITY_BUDGET_MS`) e vale para todas: qualquer detector, inclusive os antigos, pode dar
`UNKNOWN` `timeout`, como já acontecia com `rasp`. Os três são declarados pelo app e
evadíveis: um APK reassinado com o SDK corrigido devolve `match`; para app inscrito o sinal forte é o
`app_identity_mismatch` do servidor.

**Operações sensíveis e `expectedSignerDigests`.** Se a operação consta em `sensitiveOperations` da política do escopo e a política cita um sinal do cliente que o snapshot não traz, o servidor soma a regra embutida `builtin_sensitive_signals` (challenge, prioridade 0, razão `SIGNALS_MISSING`) e o adaptador responde `401 challenge-required`, sem `challengeKind`. Os três sinais de integridade do app (`app_signer_mismatch`, `installer_class`, `code_integrity`) só entram no snapshot quando o app os pede, e o `app_signer_mismatch` só sai `NOT_DETECTED` num app saudável com a lista `expectedSignerDigests` (SHA-256 em hexadecimal do certificado que assina o app; mais de um quando há rotação). Portanto, se a política do escopo cita `app_signer_mismatch` (a regra `rule_deny_app_mismatch` da política do lab cita), um app que não pede esse sinal recebe `401 challenge-required` em toda operação sensível, mesmo num aparelho saudável e com assinatura válida. Operações fora de `sensitiveOperations` não são afetadas; se a política não cita esses sinais, a lista é opcional. Pergunte ao dono do escopo quais sinais a política cita antes de ir para produção. Medido em 28/11/2026 num aparelho Android de teste: sem a lista, as duas operações sensíveis do lab deram `401 challenge-required`; com ela, 200.

- `app_signer_mismatch`: todos os certificados lidos contra a lista (hex de 64 dígitos, com ou sem `:`, qualquer
  caixa; outro valor = `configurationError` antes de chamar o nativo). `NOT_DETECTED` só se todos são esperados;
  `DETECTED` `mismatch`; `UNKNOWN` `no_reference` (lista vazia) ou `unreadable`. `detail` só com contagens.
- `installer_class`: sinal de valor, nunca `NOT_DETECTED`: `DETECTED` com `class`/`initiator` (`play`, `none`,
  `other`); `UNKNOWN` `class=unknown`. Por `adb install` dá `class=none`, `initiator=other`.
- `code_integrity`: sempre `UNKNOWN` do app (`not_compared` com o agregado, `timeout`, `partial`); quem compara com o
  registro é o servidor. O hash roda em segundo plano: na primeira coleta de um processo, com APK do
  muito grande, sai `timeout`, e as seguintes levam o agregado.
- Com os 15 sinais o cabeçalho fica abaixo de 4 KiB (limite do servidor). No iOS os três vêm `UNSUPPORTED` do lado
  nativo, depois das seis capacidades do catálogo 1.0.0 (desde 0.19.0; até 0.18.0, sem chamar o canal). Nenhuma
  falha vira `NOT_DETECTED`; nenhuma política padrão usa esses ids.

**Reatestação.** `SentomaruConfig.reattestation` cria no `initialize` um `SentomaruReattestation` nativo (as duas rotas
em https e na allowlist; `minInterval` em segundos inteiros, 24 h por padrão; rota recusada = `configurationError`).
Nada reatesta sozinho e o servidor deixa a reatestação desligada até o operador ligar o escopo
(`reattestation-disabled`). `reattestIfDue()` roda numa thread de trabalho do próprio plugin, nunca na principal e
nunca na fila do `sign` (uma reatestação pode segurar Keystore, duas chamadas de rede e uma espera de até 30 s);
`reattestationDue()` não bloqueia: responde na thread da plataforma, lendo um campo volátil do SDK. Regras do SDK Android (`contracts/sdk/sdk-api-v1.md` §2.5): `429` e rede = "agora
não" sem nova tentativa; `503 verifier-unavailable` e `409 replay` com no máximo uma nova tentativa; `session-expired`
= renove antes; `reattestation-disabled`, `reattestation-unsupported` e `installation-suspended` esperam 24 h; o
intervalo fica só em memória. Falhas locais lançam `SentomaruException` (`notEnrolled`, `strongBoxUnavailable`,
`cancelled`; falha de Keystore chega como `unknown` com a mensagem `KeyUnavailable`). Sem `reattestation` na
configuração: `invalidRequest`. iOS: `ReattestationUnsupported`, sem chamar o canal (App Attest não tem reatestação).
O resultado é consultivo. A avaliação só lê o estado e a idade da última reatestação quando uma regra da política
pede (`reattestationMaxAgeSeconds`; desafio `reattest` com `client.reattest()` desde o 0.15.0).

**Sem prova em aparelho:** o caso de reatestação do `sample/integration_test/plugin_test.dart` foi escrito e não rodou. A
reatestação com servidor real foi provada em ensaio pelo SDK Android no app `raspLab`, não pelo
plugin.

## Flag do app e estado do backend (0.6.0, C-09; aviso separado desde 0.7.0)

`SentomaruCapabilities.fetch(dio, Uri.parse('<api>/integrity/capabilities'))` lê o que o backend verifica (rota
opt-in do adaptador 4.x; sem seguir redirecionamento). Com isso, `SentomaruCapabilityGate(appEnforces: …, operations:
…)` decide se o app marca cada operação. Com o backend desligado, ele chama `onMismatch` (registre num log) e, com a
política padrão `degrade`, não marca nenhuma. Uma operação que o backend não protege também deixa de ser marcada. Para
essas operações, a chamada segue sem prova em vez de virar 503; as que o backend protege continuam marcadas e são
decididas por ele. Operação só em Observe não é desencontro: chega em `onWarning` (`operationObserveOnly`) e continua marcada.
`SentomaruMismatchPolicy.keep` mantém a marcação sempre. Rota inacessível conta como desconhecido e mantém a flag do
build. No CI do app, o job de publicação falha a
release quando a combinação é inconsistente (guia §8, passo 9).

## `onRiskEvent`: só atrito, nunca decisão

Hoje nenhum componente do Sentomaru emite `riskEvent`; o callback só dispara se o seu backend incluir esse membro
numa resposta de erro. Use-o só para pedir que o usuário confirme de novo uma ação sensível, nunca para liberar,
bloquear ou pular uma verificação: a decisão é sempre do servidor (guia §7b).

## Operação idempotente e sinais assinados (0.5.0, J-01f2)

```dart
await dio.post(url, data: body, options: Options(headers: {
  'x-sentomaru-operation': 'concluir_demanda',
  'x-sentomaru-operation-id': operationId, // um por operação de negócio; repetido nas novas tentativas
}));
```

O id também pode ir em `extra['sentomaru_operation_id']`. O interceptor manda o id e os sinais ao núcleo nativo, que os
assina (componentes opcionais, `contracts/p0-http-profile.md`); um id malformado é recusado antes do envio. Veja a nota
de migração no `CHANGELOG.md` (sinais assinados mudam a leitura de `NOT_DETECTED` no servidor).

## Assinatura de transação: inscrição pelo backend (`SentomaruTransactionKeys`, D-25)

`SentomaruTransactionKeys` inscreve, consulta e revoga a chave transacional pelo **backend do integrador**, que repassa
cada pedido assinado pelo app ao Sentomaru (contrato `transaction-keys-v1`, seção 1). O app nunca fala direto com o
Sentomaru. O `Dio` passado já tem o interceptor (`dio.addSentomaru(client)`) e `baseUrl` num host permitido; cada chamada
é um `POST` com `extra['sentomaru_operation']` = `tx_key_challenge`, `tx_key_enroll`, `tx_key_status` ou
`tx_key_revoke`, então o interceptor a assina com a chave da instalação.

```dart
final keys = SentomaruTransactionKeys(dio: dio); // caminhos configuráveis: challengePath, enrollPath, statusPath, revocationsPath

final status = await keys.status();
if (!status.acceptsPluginSignatures) {
  // Servidor sem `signatureVersions` (anterior ao v2) ou sem `v2`: o plugin só emite v2, não peça a assinatura.
}
if (!status.enrolled) await keys.enroll(biometricOnly: true); // Android: biometric-strong; false = biometric-or-credential

// Operação de negócio: corpo já codificado, o MESMO operationId em toda nova tentativa e uma assinatura nova por tentativa.
final body = Uint8List.fromList(utf8.encode(jsonEncode(pagamento)));
final extra = await keys.signedExtra(operationId: operationId, body: body, reason: 'Confirmar o pagamento', biometricOnly: true);
await dio.post('/api/pagamentos', data: body, options: Options(extra: {'sentomaru_operation': 'pagar', ...extra}));

await keys.revoke(); // 204 no backend, depois apaga a chave local
```

- `enroll` pede o desafio, cria uma chave **provisória** (a que assina não muda), envia `POST transaction-keys` e só
  com `201` chama `commitKey`; qualquer falha depois de criar a chave chama `abortKey` e relança o erro. No Android o corpo
  sai do lado nativo (cadeia de atestação contra o desafio; `strongBox` pede StrongBox). No iOS o corpo é
  `{"challenge", "publicKey", "userAuthentication": "advisory-ios"}`, **sem** `attestationChain`: evidência consultiva,
  que nunca satisfaz uma exigência de presença no servidor.
- `signedExtra` devolve `sentomaru_tx_signature` e `sentomaru_operation_id` para o `extra`. Os bytes assinados têm de ser
  exatamente os que o Dio envia: mande o corpo como os mesmos bytes (`Uint8List`); um `Map` é recodificado pelo
  interceptor. Cada assinatura é de uso único (`409 tx-nonce-replay`) e vale 5 minutos (`401 tx-signature-stale`).
- Erros HTTP são `SentomaruTransactionKeyException` (`statusCode`, `code` estável do corpo, `reason` do
  `422 user-auth-not-proven`, `retryAfter` lido do `Retry-After` em segundos ou data HTTP, limitado a 1 s..24 h). O plugin
  não repete sozinho: o app espera `retryAfter` antes de tentar de novo. Sem resposta, `code` é `transport` e `cause` traz
  o erro original. Erros da chave nativa continuam `SentomaruTransactionException`.

**Contrato que o backend expõe** (caminhos padrão; todos `POST`, corpo repassado sem alteração no envelope
`{request, context?}` para `/v1/{org}/{app}/{env}/transaction-keys/...` do Sentomaru):

| Caminho padrão no backend | Operação | Resposta ao app |
|---|---|---|
| `/api/v1/integridade/transaction-keys/challenges` | `tx_key_challenge` | `201`/`200 {challengeId, token, attestationChallenge, expiresAt}`; `429` com `Retry-After` |
| `/api/v1/integridade/transaction-keys` | `tx_key_enroll` | `201 {txKeyId, userAuthentication, attestationStatus, enrolledAt}`; `422 {code, reason}` |
| `/api/v1/integridade/transaction-keys/status` | `tx_key_status` | `200 {enrolled, txKeyId?, userAuthentication?, enrolledAt?, signatureVersions?}` |
| `/api/v1/integridade/transaction-keys/revocations` | `tx_key_revoke` | `204` |

O backend repassa o `code` do Sentomaru no corpo (o motivo do `422` vai em `attestationReason`) e o `Retry-After` no `429`.
No ASP.NET Core, o adaptador 4.19 traz essas quatro ações protegidas na `SentomaruEnrollmentControllerBase`:
`CreateTransactionKeyChallengeAsync`, `EnrollTransactionKeyAsync`, `GetTransactionKeyStatusAsync` e
`RevokeTransactionKeyAsync`. O controlador do consumidor declara as rotas e chama a ação da base, como já faz com
desafio, inscrição e renovação.

### Confirmação protegida e assinatura do resumo exibido (`confirmAndSign`, plano 44 F4, só Android)

`SentomaruTransactionSigner().confirmAndSign(...)` abre a tela de confirmação do próprio SDK Android
(`ProtectedTransactionConfirmation`) com o resumo da operação e, só depois de a pessoa tocar em "Confirmar" sem outra janela
por cima, pede a chave transacional como o `sign` e devolve o valor `sentomaru-tx-v3` do `x-sentomaru-tx-signature`, sobre o
corpo **e** o hash do resumo mostrado (contrato `transaction-summary-v1`). O servidor reconstrói o resumo a partir do corpo e
recusa um corpo que diga outra coisa (`401 tx-summary-mismatch`); ele só aceita v3 onde o dono ligou a flag
`SENTOMARU_TX_SIGNATURE_V3` (desligada em todo ambiente em 15/12/2026).

```dart
final header = await const SentomaruTransactionSigner().confirmAndSign(
  operationId: operationId,
  body: body, // os mesmos bytes que o Dio envia
  summary: const SentomaruTransactionSummary(
    amount: '1250.00', currency: 'BRL', recipientName: 'Nome do favorecido', recipientKey: 'chave-pix', recipientInstitution: 'Banco',
  ),
  texts: const SentomaruConfirmationTexts(title: 'Confirm the payment', confirm: 'Confirm', cancel: 'Cancel'), // opcional; padrão em português
  biometricOnly: true,
);
```

- Erros novos: `invalidSummary` (campo fora do formato; nada é mostrado) e `screenObscured` (toque encoberto; recuperável,
  nada assinado). `cancelled` vale para a tela e para o prompt. Sem atividade em primeiro plano, `unavailable`.
- O resumo é dado pessoal do favorecido: passa uma vez ao lado nativo e não é guardado, registrado nem enviado; só o hash sai,
  no cabeçalho.
- **iOS:** ainda não. No iOS a chamada lança `unsupported`: o SDK iOS tem a tela, mas a ponte Flutter do iOS não a abre.
- Provado num aparelho Android de laboratório (API 35) em 15/12/2026, pelo canal do plugin: tela com `FLAG_SECURE`,
  textos vindos do Dart, cancelar, toque encoberto, resumo inválido, sem chave e assinatura v3 verificada com PIN
  (registro com o fornecedor, plano 44 F4). O que a assinatura **não** prova: que a pessoa leu a
  tela; neste aparelho, biometria forte (só o caminho da credencial do aparelho foi medido).

#### Operações sem valor (#833, contrato `operation-summary-v1`)

`confirmAndSign` recebe também `SentomaruPixKeyChangeSummary` (troca de chave PIX; `SentomaruPixKeyType` no formato estrito do
DICT) e `SentomaruOperationApprovalSummary` (aprovação genérica com código de ação), sob o mesmo cabeçalho v3. A tela nativa
mascara só o CPF e a chave aleatória. Os textos padrão estão em português; o app passa os de inglês e espanhol em
`SentomaruConfirmationTexts` (`pixKeyTitle`, `keyTypeLabels`, `approvalTitle`, `actionLabels` e os demais). Use só quando
`SentomaruTransactionKeyStatus.summaryKinds` listar o perfil. Um `kind` que o plugin não conhece é `invalidSummary`, sem tela.

```dart
await const SentomaruTransactionSigner().confirmAndSign(
  operationId: operationId,
  body: body,
  summary: const SentomaruOperationApprovalSummary(action: 'demand_completion', subject: 'Demanda 4821'),
  texts: const SentomaruConfirmationTexts(approvalTitle: 'Confirm the request', actionLabels: {'demand_completion': 'Complete request'}),
);
```

## Play Integrity (C-04b, plugin 0.4.0)

`SentomaruConfig(playIntegrityCloudProjectNumber: <número do projeto Google Cloud>)` liga o token consultivo do Play
Integrity na inscrição (SDK Android). Sem o campo, nada muda. Qualquer falha (sem Google Play, emulador, quota, rede)
inscreve sem o token. Contrato: the Sentomaru Play Integrity API contract.

## Eventos de sinal e de resposta do servidor por opção (0.14.0)

```dart
final sub = client.signalEvents.listen((e) {
  switch (e.kind) {
    case SentomaruSignalEventKind.signal:          // Android; no iOS só os três ids de base (client.signalEventsSupported)
      log('${e.type} ${e.state?.wireName} ${e.reasonCodes}'); // no máximo avisar e registrar
    case SentomaruSignalEventKind.serverResponse:  // resposta 401/403 de requisição assinada pelo interceptor
      if (e.code == 'challenge-required' && e.challengeKind == 'step_up') pedirReautenticacao();
      if (e.isReattestChallenge) reatestarERepetirUmaVez(); // 0.15.0: client.reattest(), depois a operação uma vez
      if (e.code == 'installation-suspended') mostrarSuspensaoPreservandoRascunhos();
      if (e.code == 'installation-revoked') inscreverDeNovo();
  }
});
await client.collectSignalsSnapshot(rasp: true); // os eventos `signal` saem das coletas que o app já faz
```

Eventos informativos, não veredito: quem controla o processo pode suprimi-los ou inventá-los, e o servidor decide a
cada requisição. Nada é construído enquanto ninguém escuta. No iOS os eventos `signal` são só os de `root_indicated`, `debug_attached` e
`emulator_detected` (os detectores D-05/D-12c não existem lá); os `server_response` vêm do Dio em qualquer plataforma. Detalhes no CHANGELOG 0.14.0 e no guia de integração.

**Desafio `reattest` (0.15.0).** A política pode exigir uma reatestação recente aprovada pelo servidor antes de
uma operação. O app recebe `challenge-required` com `challengeKind: reattest`, chama `client.reattest()` (a reatestação
sem o prazo local) uma vez e repete a operação uma vez com nonce novo; quem confere é o servidor, na nova
avaliação. Com `ReattestationNotNow` mostra "tente mais tarde" e não repete; se a repetição voltar a ser desafiada, não
reatesta de novo nesta operação. O plugin não reatesta nem repete sozinho.


## Leitura de assets selados (0.17.0; provado no aparelho de referência e medido no emulador; controle da CLI a partir da `cli-v0.5.0`)

Para os arquivos que o controle `asset-encryption` da CLI sela (`contracts/devsecops/cli-v1.md`), o app troca
`rootBundle.load(chave)` por `SentomaruSealed.load(chave)` (`Future<Uint8List>`, mesma chave do `pubspec.yaml`) e lê o
arquivo de strings por `SentomaruSealed.string(chave)` (`null` para chave ausente). A decifração é no lado Android do
plugin, pelo módulo `sealed` do SDK, e no lado iOS pelo `SentomaruSealed.Reader` do SDK Swift; não há criptografia em
Dart. Falhas tipadas: `SentomaruSealedException` com `notSealed`, `integrity` ou `formatUnsupported`; fora de Android e
iOS, `UnsupportedError`.

**iOS (#753, não lançado; só lógica e Simulator, nada em iPhone):** quem sela é `sentomaru seal-ios --flutter`, numa
fase Run Script do alvo `Runner` depois de "Thin Binary" e antes da assinatura que o Xcode faz no fim
(`--bundle "$TARGET_BUILD_DIR/$WRAPPER_NAME" --source "$SRCROOT/.." --assets assets/dados/catalogo.json`). Os arquivos
protegidos **não** entram nos `assets` do `pubspec.yaml` do release (senão o Flutter leva a cópia em claro ao
`App.framework`, e a CLI recusa com `original-in-bundle`); o vínculo é `CFBundleIdentifier` + `CFBundleVersion` inteiro
(um `CFBundleVersion` com ponto é recusado), proposta do #753 à espera da confirmação do dono. **`SentomaruSealedException` não estende
`SentomaruException`**: um `on SentomaruException catch` não pega as falhas da leitura selada (são de outro domínio,
os códigos do formato); trate as duas quando o código chamar `load`/`string`.

```dart
await SentomaruSealed.configure(allowPlainFallback: kDebugMode, plainStringsKey: 'assets/textos.json');
final catalogo = await SentomaruSealed.load('assets/dados/catalogo.json');
```

- **É ofuscação de dados, não sigilo:** quem tem o APK recupera os arquivos; um revisor independente
  os recuperou em 4 min 37 s só com o APK e o esquema público. Segredo de servidor não vai no app, selado ou não.
- **Custo medido no aparelho de referência:** a primeira leitura de 1 MiB pelo canal teve p50 de 106 ms em 30 arranques frios,
  acima do limite declarado de 50 ms, em dois modos: ~40 ms na minoria (12 de 30) e ~115 ms na maioria (18 de 30). Que
  o modo lento venha da disputa com a subida do engine é hipótese, não testada no aparelho. No emulador, ler
  depois do primeiro quadro **não** ficou mais barato: o p50 subiu de 202 a 248 ms em todos os tamanhos, por causa não
  diagnosticada; o experimento não decide a hipótese. As leituras seguintes têm p50 18,4 ms.
- **Sem a CLI** (`flutter run`, testes), só com `allowPlainFallback: true` o plugin lê o arquivo em claro, e só quando
  o pacote não tem `header.bin`; desligado por padrão, ligue só com `kDebugMode`. Num pacote selado a opção não tem
  efeito. Arquivo ausente nesse caso vira `SentomaruException` com `details` `AssetNotFound`, não
  `notSealed`.
- `Image.asset`, `rootBundle` e fontes leem sem o plugin: arquivo lido por eles não pode ser selado.
- O marcador `SentomaruFlutterSealed` (`-keepnames` nas regras do plugin) é o que a CLI procura no DEX; prova só que o
  leitor está linkado.

## Pinning da chave do servidor no Dart (0.16.0, C-03a; provado no emulador e no aparelho de referência na C-03b)

O `HttpClient` do `dart:io` não lê o `network_security_config` que a CLI gera para o lado nativo. A parte Dart
é uma linha a mais, na mesma instância de `Dio` que fala com o host fixado, **antes** do `addSentomaru` e da primeira
requisição:

```dart
final pins = SentomaruPins.fromProfileSection(perfil['controls']['network-pinning']); // a mesma seção da CLI
final outcome = dio.addSentomaruPinning(pins); // SentomaruPinningInstall.installed (Android) ou .unsupportedPlatform
dio.addSentomaru(client, routes: rotas);       // ou, numa linha só: dio.addSentomaru(client, routes: rotas, pins: pins)
pins.events.listen((e) => log('${e.reason.wireName} ${e.host}')); // opcional, local, informativo
```

- **Fonte dos pinos:** a seção `network-pinning` v1 do perfil `protect` (`contracts/devsecops/cli-v1.md`), passada pelo
  app (configuração explícita; o plugin não lê o manifesto nem o perfil sozinho). `fromProfileSection` aplica as mesmas
  regras de estrutura da CLI e falha com `FormatException` cuja mensagem é o caminho do campo
  (`network-pinning.domains.pins`), nunca um valor. **Não** confere expiração passada nem o teto de 180 dias: no
  aparelho o relógio não é o do build; uma data passada só deixa o pin-set inativo.
- **Como confere:** a linha põe no `HttpClient` uma `connectionFactory`. Para um host da seção, ela abre o TCP, faz o
  handshake TLS (âncoras do `context`, padrão do sistema, e conferência do nome), calcula o SHA-256 do
  `SubjectPublicKeyInfo` da **folha** e só entrega o socket ao `HttpClient` se o pino estiver em `pins ∪ backupPins`;
  senão fecha o socket e a chamada falha com `SentomaruException(pinningRefused, details: 'pin_mismatch')` dentro de
  um `DioException`. Como o `HttpClient` só escreve depois disso, nenhum byte da requisição (linha, cabeçalhos,
  assinatura RFC 9421, corpo) sai na recusa; o `validateCertificate` do Dio não é usado porque roda depois do envio
  (há um teste de controle mostrando isso). Um ensaio provou no emulador
  (proxy de interceptação: handshake completo e zero bytes de aplicação) e no aparelho de referência (chave não fixada: nenhuma
  requisição completa no servidor; zero bytes não é medido no aparelho); a falha aberta depois da expiração, só no
  emulador. A ficha afirma: "no Flutter ela vale para o `Dio` em que a linha do plugin foi instalada".
- **Falha fechada:** host fixado com proxy configurado no `HttpClient` (o TLS seria feito por cima do túnel, sem
  conferência) → `details: 'proxy'`, sem conectar ao proxy; `http` para host fixado → `details: 'cleartext'`, também
  depois da expiração (como o `domain-config` do Android). Falha de TLS detectada antes pela pilha mantém a
  `HandshakeException`. **Lista de proxies com `DIRECT`** (`findProxy` → `'PROXY p:8080; DIRECT'`): o `HttpClient`
  passa à entrada seguinte depois da recusa, e o host fixado é alcançado **direto e conferido**, nunca pelo proxy; a
  recusa só é terminal quando a lista não tem `DIRECT`.
- **Cancelamento:** se o `connectionTimeout` vence durante o handshake, o socket que ainda chegar é destruído e nunca
  entregue. Um handshake que nunca termina (par mudo) fica pendurado como no `HttpClient` sem fábrica (medido no Dart
  3.11: o `cancel` do `SecureSocket.startConnect` não fecha um handshake em curso).
- **Expiração:** como no Android, a data vale à meia-noite do fuso do aparelho e os pinos são conferidos enquanto
  `agora <= expiração`; depois o host volta à confiança do sistema (falha aberta por desenho). Atrasar o relógio mantém
  o pin-set; adiantá-lo o desliga.
- **`includeSubdomains`** e casamento: a entrada exata vence; senão o pai mais longo com `includeSubdomains`. Caixa e um
  ponto final são normalizados (`host.` não escapa da entrada).
- **Hosts fora da seção — mudança de comportamento (incompatível para quem personaliza a confiança):** conectam como
  antes (direto ou pelo proxy do app), **exceto** que, com uma `connectionFactory`, o `HttpClient` deixa de aplicar o
  `context` e o `badCertificateCallback` que o app tenha posto no `createHttpClient` (ele não os expõe) a toda conexão
  https direta. Consequências: um app que **restringe** a confiança (`HttpClient(context:
  SecurityContext(withTrustedRoots: false)..setTrustedCertificates(minhaCA))`) volta a confiar nas CAs do sistema nos
  hosts não fixados, e um `badCertificateCallback` de desenvolvimento deixa de valer. Repasse os dois:

  ```dart
  final ctx = SecurityContext(withTrustedRoots: false)..setTrustedCertificates('minha-ca.pem');
  dio.httpClientAdapter = IOHttpClientAdapter(createHttpClient: () => HttpClient(context: ctx));
  dio.addSentomaruPinning(pins, context: ctx); // sem `context:` aqui, os hosts não fixados usariam o sistema
  ```

  O `context` vale para toda conexão https direta (fixados inclusive); o `onBadCertificate`, só para hosts fora da
  seção, nunca para um host da seção, nem depois da expiração (como o Android, que volta só às âncoras do sistema). No
  túnel de proxy o `HttpClient` continua usando os dele. O `keyLog` do app se perde; uma `connectionFactory` do próprio
  app é substituída.
- **Adapter:** só o `IOHttpClientAdapter` padrão (outro tipo, `native_dio_adapter`, Cronet ou subclasse → `ArgumentError`).
  A linha põe um `IOHttpClientAdapter` **novo** com o `createHttpClient` (ou `onHttpClientCreate`) e o
  `validateCertificate` do app: proxy e ajustes do `HttpClient` do app ficam, e um `HttpClient` já criado sem a fábrica
  (um `Dio` que já fez requisição) não é reaproveitado. Isso diverge da spec, que pedia envolver o adapter existente:
  envolvê-lo não pega o `HttpClient` que ele guarda em cache. Instalar duas vezes, ou depois do `addSentomaru`
  (o redirecionamento do interceptor podia já ter herdado o adapter antigo), dá `StateError`. Trocar o adapter ou o
  `createHttpClient` depois da linha desliga o pinning. O adapter antigo não é fechado (pode ser de outro `Dio`); um
  `HttpClient` dele em cache fecha as conexões ociosas no `idleTimeout`. `addSentomaru(..., pins:)` não devolve o
  resultado da instalação: para saber se o pinning entrou (fora do Android não entra), use `addSentomaruPinning`.
- **Eventos:** `pins.events` (broadcast, só em memória, nada é enviado) entrega `SentomaruTransportEvent`
  (`kind` `transport`, `type` `pin_failure`, `reason` `pin_mismatch` | `tls_untrusted` | `tls_other`, `host` da
  seção que casou, nunca o subdomínio pedido, e `sequence` própria desse `SentomaruPins`, separada do stream de sinais).
  Sem IP, porta, URL, caminho, cabeçalho, certificado, chave apresentada nem horário. Recusas de proxy e de `http` não
  viram evento (são da configuração do app, e a exceção já diz). Não é veredito.
- **Testes (o que provam):** `test/pinning_transport_test.dart` usa `Dio` + `IOHttpClientAdapter` + `HttpClient`
  reais contra servidores loopback que contam cada byte recebido, com PKI gerada pelo `openssl` no teste (nada
  versionado). Como os hosts fixados são nomes DNS, os testes trocam só a resolução (TCP para 127.0.0.1, com o nome
  ainda no SNI e na conferência); o `SecureSocket.startConnect`/`Socket.startConnect` de produção roda só para hosts
  por IP (não fixáveis). Provam, no Dart da VM Linux: pino casa → envia; não casa → handshake no par e **zero** bytes
  de requisição; proxy/`http` recusados; lista com `DIRECT`; redirecionamento do `HttpClient` e do interceptor;
  keep-alive; expiração no limite; host fora da seção. O aparelho é a C-03b. A classificação `tls_untrusted` lê o
  texto `CERTIFICATE_VERIFY_FAILED` do BoringSSL (Dart 3.11, fixado no teste); se mudar, o evento cai em `tls_other`
  e a recusa não muda. Num fuso cujo horário de verão pula a meia-noite, a expiração do Dart e a do Android podem
  diferir em até 1 h.
- **Limites:** só a folha (o Dart não entrega a cadeia; pino de intermediária ou raiz nunca casa); só o `Dio` em que a
  linha foi instalada (outras instâncias, `HttpClient` cru, `package:http`, WebView ficam fora); só Android (no iOS a
  linha devolve `unsupportedPlatform` e não faz nada); não resiste a quem controla o processo (hooks, reempacotamento);
  sem kill switch remoto nem modo "só reportar".

### Fora do `Dio`: `package:http` e `HttpClient` cru (G14, sem prova em aparelho)

`sentomaruPinnedHttpClient(pins, {context, onBadCertificate})` devolve `(HttpClient, SentomaruPinningInstall)`: no
Android, um `HttpClient` do `dart:io` com a mesma `connectionFactory` da linha do `Dio` (mesma conferência, mesmas
recusas de proxy e `http`, mesmos eventos em `pins.events`, mesmo `context`/`onBadCertificate`); fora dele,
`unsupportedPlatform` e um `HttpClient(context: context)` sem pino. O plugin não depende do `package:http`; quem usa
embrulha o cliente:

```dart
final (httpClient, outcome) = sentomaruPinnedHttpClient(pins);
final client = IOClient(httpClient); // import 'package:http/io_client.dart' (dependência do app)
```

Vale só para o cliente devolvido. **Testes:** `test/pinning_http_client_test.dart` (mesmo laboratório do
`pinning_transport_test.dart`): chave fixada e backup aceitas; chave não fixada recusada com **zero** bytes no servidor
e evento `pin_mismatch`; `http` recusado; host fora da seção passa; expiração volta à confiança; fora do Android não
fixa. O `IOClient` em si não é exercitado e não há prova em aparelho.

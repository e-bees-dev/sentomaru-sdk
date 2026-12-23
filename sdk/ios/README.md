# sdk/ios

SDK Swift do Sentomaru para iOS (SwiftPM, iOS 15+; macOS 13+ só para os testes). Mesmo protocolo do SDK
Android: inscrição com App Attest, sessão, assinatura RFC 9421 do perfil `sentomaru-p0`, renovação, rotação e reset.
Sem dependência externa (Foundation, CryptoKit, Security, DeviceCheck).

**Estado:** núcleo do SDK com testes no host macOS. O `swift test` não usa iPhone nem objeto real da Apple (atestação
ou asserção emitida por um aparelho); a evidência de aparelho (um iPhone 13; perfil, "Objetos reais") foi conferida só offline, nos vetores (`app-attest-device-d10a.json`). Nenhum
iPhone foi inscrito contra o servidor. O plugin Flutter iOS (`sentomaru_flutter` 0.18.0; sinais desde 0.19.0) compila estes fontes
no seu pod por links simbólicos (`sdk/flutter/sentomaru_flutter/ios/Classes/SDK`, um por arquivo): arquivo novo aqui
precisa do link lá (o teste `ios_sdk_sources_test.dart` do plugin falha sem ele). No pod os dois módulos viram um só, por
isso o `@_exported import SentomaruCore` só existe quando o módulo existe (`#if canImport`).

## Módulos

- `SentomaruCore`: perfil (`Profile`), `Content-Digest` (RFC 9530), regras de mensagem, base de assinatura,
  `MessageSigner`, `EnvelopeCodec` e `SentomaruError`. Sem Keychain, sem rede.
- `Sentomaru`: `SentomaruConfig`, `SentomaruClient`, chave no Secure Enclave, App Attest, Keychain, transporte
  `URLSession` e sinais (`SignalsCollector`). Reexporta o `SentomaruCore`.

## Pacote binário (Swift Package com XCFramework)

`tools/make-xcframework.sh <saída>` gera `Sentomaru.xcframework`, `SentomaruCore.xcframework` e o `Package.swift` que os usa (aparelho arm64; simulador arm64 e x86_64).
`tools/check-xcframework-consumer.sh <saída>` compila um projeto limpo com ele. É o que o job `ios-build` do `sdk-release.yml` roda quando `with_ios` está ligado; o cliente
recebe `sentomaru-ios-<versão>.zip` no conjunto assinado e o confere com `verify_sdk.py --with-ios`. **Nada foi publicado ainda.** Num `switch` sobre um enum público do pacote
binário, o Swift 6 pede `@unknown default` (menos em `OperationSummary`, que é `@frozen`).

## Uso

```swift
let config = try SentomaruConfig(organization: "org", app: "app", environment: "hml",
                                 allowedHosts: ["api.consumidor.example"],
                                 enrollmentUrl: "https://api.consumidor.example/v1/org/app/hml/installations",
                                 renewalUrl: "https://api.consumidor.example/v1/org/app/hml/sessions")
let client = try SentomaruClient.live(config: config)
let transport = SentomaruTransport(allowedHosts: config.allowedHosts)

// O desafio vem do backend do consumidor.
let grant = try await client.enroll(challenge, send: transport.enroll)

// Requisição do app: assinada no último passo, com renovação antes quando devida. Com `signals:` o snapshot de
// sinais vai assinado em x-sentomaru-signals; sem ele (padrão), nenhum snapshot.
let session = SentomaruURLSession(client: client, transport: transport, signals: SignalsCollector())
let (data, response) = try await session.data(for: request, operation: "checkout")
```

`SentomaruClient.live(config:)` usa `SecureEnclaveKeys`, `KeychainInstallationStore` e
`DeviceCheckAppAttestService`; devolve o mesmo cliente para o mesmo escopo. O mesmo escopo com outra configuração
(hosts, `enrollmentUrl`, `renewalUrl` ou carência) falha com `InvalidRequest:PARAMS`. O construtor recebe as quatro
portas (`InstallationKeys`, `InstallationStore`, `AppAttestService` e o relógio) para testes.

**`send` não pode chamar o cliente.** As operações do cliente passam por uma fila única, não reentrante: `enroll`,
`rotate` e `renew` seguram a fila enquanto esperam o `send`. Um `send` que chame o mesmo cliente (por exemplo,
`sign` ou `state()`) espera para sempre. O `send` só entrega a mensagem assinada e devolve a resposta;
`SentomaruTransport.enroll` e `.renew` já fazem isso.

| Chamada | O que faz |
|---|---|
| `state()`, `sessionId()`, `retiredKeys()` | `notEnrolled`, `enrolled`, `enrollmentRequired`, `keyInvalidated`; sessão atual; chaves aposentadas na carência |
| `enroll(challenge, send:)` | Gera a chave no Secure Enclave, atesta com App Attest e envia o corpo v1.7 (`attestationFormat: "apple-app-attest"`) |
| `rotate(challenge, send:)` | Chave nova com prova da anterior; o servidor cria uma instalação NOVA (id e chave novos) e marca a anterior como substituída (`superseded_at`), sem revogá-la (observado no iPhone 13, L18); reenvio idempotente do mesmo corpo |
| `sign(method:targetURI:operation:body:optional:)`, `signRequest(_:)` | Mensagem assinada (`sig1`, `ecdsa-p256-sha256`, assinatura P1363 de 64 bytes) |
| `needsRenewal()`, `canRenewNow()`, `renewalBackingOff()`, `lastRenewalFailure()`, `renewalGate()` | Mesmas regras da J-04r: margem `min(120 s, vida/5)`, espera de 60 s, degraus 5/15/60 s em `SUSPENDED` |
| `renew(send:)`, `renewIfDue(send:)`, `markGrantStale()` | Renovação assinada com asserção App Attest no corpo (abaixo) |
| `reset()` | Apaga registro, chaves do escopo e estado de renovação |
| `SentomaruURLSession.signed(_:operation:)`, `.data(for:operation:)` | Assina um `URLRequest`, com o snapshot de sinais em `x-sentomaru-signals` quando criado com `signals:`; reenvia uma vez depois de `403 session-expired` |
| `SignalsCollector().snapshot(rasp:appIntegrity:)`, `SignalsSnapshot.json()`, `.headerValue()` | Sinais do aparelho no formato do cabeçalho (abaixo) |

## Garantia de inscrição portátil: `EnrollmentAssurance` (D-W-port)

Decisão de projeto (11/11/2026): a lógica de "garantir a inscrição" que cada app reimplementava (reaproveitar a
instalação, reinscrever só quando necessário) passa a morar no SDK. `EnrollmentAssurance` é essa lógica, portada de
um app consumidor via os ports Android (`EnrollmentAssurance`) e Flutter (`SentomaruEnrollmentAssurance`).

```swift
let assurance = EnrollmentAssurance(client: client, principalStore: PrincipalStore())

let result = try await assurance.ensureEnrolled(subject: subject, tenant: tenant,
    challengeProvider: { s, t in try await myBackend.fetchChallenge(s, t) },
    grantSender: transport.enroll)
guard result.current else { return } // uma chamada mais nova (outro sujeito/tenant) já venceu
let sessionId = try await (result.sessionId ?? client.sessionId()) // nil = nada mudou, a sessão ativa já é a certa
```

**Sem ramo de rotação.** Os ports Android e Flutter também rotacionam a chave depois de uma atualização do app
(D-04b/D-04d), guiados por `reenrollmentReason()`. Esse método não existe no iOS (a atestação do App Attest nunca
leva a versão do app, como o próprio comentário de `SentomaruClient` já documenta): sem sinal para decidir "o app
atualizou, rotacione agora", `EnrollmentAssurance` aqui só reaproveita ou reinscreve do zero.
`SentomaruClient.rotate(_:send:)` continua existindo (D-04d) para quem tiver motivo próprio de chamá-lo;
`ensureEnrolled` nunca o chama. Por isso também não há thread de fundo, timeout nem espera de "settle" aqui, ao
contrário dos outros dois ports.

**O mesmo contrato dos outros dois ports** (reaproveitar/reinscrever, serialização por "o mais recente vence",
principal com cópia de reserva, motivos sem dado pessoal, `forgetInstallation`, hook `legacyPrincipal`). `
PrincipalStore` guarda o principal no mesmo Keychain de proteção de dados que o próprio `SentomaruClient` usa
(`KeychainItems`, sem dependência nova), com cópia de reserva em `UserDefaults` — diferente do Android, o item do
Keychain em si não perde a chave de cifra sozinho, mas a cópia ainda protege contra uma falha transitória de
leitura (`errSecInteractionNotAllowed` antes do primeiro desbloqueio) sem resetar uma instalação perfeitamente boa.

**Reinstalação no iOS:** desinstalar não apaga o Keychain (seção "Keychain" abaixo). `EnrollmentAssurance` resolve
isso por conta própria com um marcador em `UserDefaults` (que a desinstalação apaga): ausente, apaga o principal e
chama `reset()` antes de decidir qualquer coisa.

**Migrando um app que já tinha essa lógica:** troque a leitura/escrita do seu próprio armazenamento do principal e
do `sessionId`, e as chamadas diretas a `state()`/`reset()`/`enroll()` em volta disso, por uma instância de
`EnrollmentAssurance` e uma chamada a `ensureEnrolled`. Se o app já guardava o principal em algum lugar seu, passe
`legacyPrincipal` lendo esse valor antigo: consultado só quando o armazenamento do próprio SDK estiver vazio e a
instalação já estiver `.enrolled`, evita que a troca de versão force uma reinscrição de toda instalação existente.

**Provado:** `EnrollmentAssuranceTests` (modelo: `ClientFlowTests`/`KeychainTests`), com fakes (`SoftwareKeys`,
`FakeAppAttest`, `MemoryStore`) e um `PrincipalStore` real sob um Keychain de arquivo descartável no macOS — todas
as decisões acima, concorrência real (`Task`), o hook de migração, o guarda de reinstalação. **Não provado:**
iPhone real, App Attest real, servidor real, e a troca efetiva do app consumidor de referência para esta API.

## Mensagem ao usuário quando a operação é bloqueada (`SentomaruUserMessage`)

O SDK devolvia só códigos. `SentomaruUserMessage` (contrato `contracts/sdk/user-message-v1.md`) traz um texto padrão curto em pt-BR, en e es
("Algumas operações críticas estão bloqueadas até a aprovação…"), chave estável `critical_operations_blocked`, igual para toda situação e sem código,
motivo nem detalhe de detecção. Os códigos de `SentomaruError` e a semântica não mudam.

```swift
// erro do SDK: nil quando o código não é bloqueio (cancelled, invalidRequest, ...); o app decide o que mostrar
let text = error.userMessage()                                   // idioma do aparelho
let own = error.userMessage(locale: "es", overrides: ["es": "…"]) // o host sobrescreve por idioma resolvido (pt-BR, en, es)
// resposta do backend (challenge, defer, negado): SentomaruUserMessage.resolve(.challenge)
```

Idioma: `pt*` vira pt-BR, `es*` vira es, o resto `en`. Sobrescrita vazia é ignorada. Quais códigos são bloqueio (4 situações: `attestation_failed`, `enrollment_pending`, `unavailable`, `verification_denied`): mapa completo em `contracts/sdk/user-message-vectors-v1.json` (`mobileCodes.map`).
**Provado:** `UserMessageTests` contra o vetor
`contracts/sdk/user-message-vectors-v1.json` (inclui `testSentomaruErrorAccessorKeepsTheCodeAndOnlyAddsTheMessage`, com erros reais lançados/capturados, não só códigos soltos). `OfflineError` e `TransactionError` não ganharam acessor (erros locais de selo e de chave transacional, fora
do mapa do contrato).

## Chave da requisição: só Secure Enclave

A chave P-256 da instalação é criada no Secure Enclave (`SecureEnclave.P256.Signing.PrivateKey`, CryptoKit). O
Keychain guarda só o blob que o próprio Secure Enclave cifra; a chave privada nunca sai dele. Sem Secure Enclave
(simulador, Mac sem o chip), `generate` lança `SentomaruError.unsupported(.SECURE_ENCLAVE)` e nada é criado. Não há
chave em software como alternativa silenciosa: a chave em software existe só nos testes (`SoftwareKeys`, efêmera).

## App Attest

`AppAttestService` é uma porta; a de produção é `DeviceCheckAppAttestService`. Com `isSupported == false` a inscrição
falha com `unsupported(.APP_ATTEST)` e não envia nada. O app precisa da capacidade App Attest e do entitlement
`com.apple.developer.devicecheck.appattest-environment` igual ao `apple_attest_environment` do escopo.

- Inscrição: `clientDataHash = SHA-256(attestationChallenge ‖ SPKI)`; `keyId` de 32 bytes e `attestationObject` de 1 a
  32 768 bytes conferidos antes do envio.
- O `keyId` App Attest é gravado no registro antes do `attestKey`. Uma nova tentativa (resposta perdida, processo
  morto) atesta a mesma chave em vez de deixar uma órfã. Só depois de `serverUnavailable` (`NetworkUnavailable`) a
  chave é reaproveitada; depois de sucesso ou de outra falha, a próxima tentativa gera outra, como manda a Apple.
- Renovação: corpo exatamente `{"appAssertion":"<base64 do CBOR>"}`, com `clientData =
  "sentomaru-app-assertion-v1\n" ‖ sessionId ‖ "\n" ‖ nonce ‖ "\n" ‖ base64url(SHA-256(SPKI))`. O contador da asserção
  é do App Attest; o servidor exige que ele suba.
- Chave App Attest inválida numa asserção (`keyInvalidated`): o grant é apagado e a chamada lança
  `enrollmentRequired`; o app reinscreve (`reset` + `enroll`).

- Reatestação (w220-18, contrato `reattestation-v1.md` 1.1, migração 0329 no servidor):
  `client.reattest(challengeUrl:submitUrl:send:)` pede o desafio (`reattest_challenge`), gera uma asserção App Attest
  sobre `clientData = "sentomaru-app-reattest-v1\n" ‖ challengeId ‖ "\n" ‖ base64url(desafio) ‖ "\n" ‖
  base64url(SHA-256(SPKI))` e envia `{"challengeId":…,"appAssertion":…}` (`reattest`). Roda na mesma fila da renovação:
  as duas usam o mesmo contador. Resultado `.completed` (com `passed`), `.notNow(.RATE_LIMITED | .UNAVAILABLE)` ou
  `.refused(code, status)`; sem nova tentativa dentro da chamada. Desligada no escopo: `.refused("reattestation-disabled")`.
  Prova só com `swift test` (servidor falso e vetores `app-attest-reattestation-v1.json`); a prova em iPhone contra o
  HML é da coordenação. As pontes híbridas (Flutter, Cordova, React Native, Capacitor, KMP) chamam `reattest` desde a
  w220-3a2 pelo `SentomaruTransport.reattest(_:)` (status, corpo limitado e `Retry-After` de 0 a 86400 s), só em teste
  de host; o `iosMain` Kotlin do KMP ainda não.

**Asserção na renovação:** vem do contrato v1.11 (com `authData` real). O servidor desta árvore exige a asserção na renovação
de instalação iOS com chave App Attest gravada. Só provado contra os vetores e o servidor falso de `swift test`: o SDK
ainda não foi reexecutado contra o servidor com essa asserção. Os vetores
estão fixados em `Tests/SentomaruTests/Fixtures/app-attest-assertion-v1.json` (SHA-256 `03921955…`); o teste compara
a cópia com o arquivo do repositório quando ele existir.

## Keychain

Itens genéricos com `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, `kSecAttrSynchronizable = false`, no data
protection Keychain. Serviços: `br.com.ebees.sentomaru.installation` (registro, conta = escopo) e
`br.com.ebees.sentomaru.keys` (blob da chave, conta = alias). Registro ilegível ou de outra versão vira
`keyInvalidated`.

**Desinstalar o app não apaga o Keychain.** No iOS, itens do Keychain costumam sobreviver à desinstalação (é
comportamento da Apple, não provado aqui em aparelho). Reinstalado no mesmo aparelho, o app pode encontrar a
instalação anterior. Para começar do zero, o app chama `reset()` na primeira execução, por exemplo com um marcador em
`UserDefaults`, que a desinstalação apaga.

## Sinais

Sem sinais, uma operação listada em `sensitiveOperations` da política sai `challenge` por `SIGNALS_MISSING`, mesmo num
aparelho limpo (prova num iPhone: inscrição 201, renovação 200, `criar_demanda` 401
`challenge-required`). O `SignalsCollector` coleta as seis capacidades do catálogo 1.0.0, as que a
política padrão lê, com os mesmos ids, versões, ordem e formato JSON do SDK Android:

No iOS não existe `expectedSignerDigests`: os sinais de integridade do app são do Android (`app_signing_digest` sai `UNSUPPORTED`). A regra é a mesma do Android: se a operação consta em `sensitiveOperations` e a política cita um sinal do cliente que o snapshot não traz, o servidor soma `builtin_sensitive_signals` (`SIGNALS_MISSING`) e o adaptador responde `401 challenge-required`, sem `challengeKind`. Antes de listar uma operação como sensível para um app iOS, confira com o dono do escopo se a política cita só sinais que o coletor iOS envia.

| Capacidade | iOS | Estados |
|---|---|---|
| `debug_attached` | `P_TRACED` do processo (`sysctl` `KERN_PROC_PID`); detalhe `debugger_connected` | `DETECTED`, `NOT_DETECTED`; `ERROR` se o `sysctl` falhar |
| `emulator_detected` | build de simulador (`targetEnvironment(simulator)`); detalhe `matched_indicators` | `DETECTED` no simulador, `NOT_DETECTED` no aparelho |
| `root_indicated` | só no aparelho: caminhos conhecidos de jailbreak (com e sem raiz, como `/var/jb`), escrita fora do sandbox, biblioteca de hooking carregada (`dyld`); detalhe `jb_path`, `sandbox_write`, `hooking_library` (booleanos, nunca o caminho); resultado guardado 60 s (abaixo) | `DETECTED`, `NOT_DETECTED`; `UNKNOWN` (`reason=simulator`) no simulador, que enxerga o disco do Mac |
| `app_signing_digest` | o iOS não expõe o certificado de assinatura ao app | `UNSUPPORTED` |
| `installer_source` | não há pacote instalador no iOS | `UNKNOWN` (`reason=not_applicable`) |
| `os_version` | `ProcessInfo.operatingSystemVersion`; detalhe `platform` (`ios`) e `release` (`18.1.0`) | `DETECTED` |

Com `snapshot(rasp: true)` e/ou `snapshot(appIntegrity: true)` os ids RASP e de integridade do app saem `UNSUPPORTED` (não há
checagem iOS para eles), como o plugin Flutter já fazia. Fora de iPhone/iPad e simulador, `emulator_detected` e
`root_indicated` saem `UNKNOWN` (`reason=not_ios_device`): o host macOS do `swift test`, app Mac Catalyst e app de
iPhone/iPad rodando num Mac com Apple silicon (`isiOSAppOnMac`). No Mac existem `/bin/bash` e `/usr/sbin/sshd`, então
tratá-lo como aparelho daria `root_indicated` sempre `DETECTED` (revisão R, M1).

**Envio assinado (desligado por padrão).** Como o interceptor OkHttp do Android, o `SentomaruURLSession` não coleta
sozinho: o padrão é `signals: nil` (sem snapshot, a não ser o que o app puser). Com
`SentomaruURLSession(client:transport:signals: SignalsCollector())` ele coleta de novo a cada assinatura (o reenvio
depois de renovar também), depois da renovação e logo antes de assinar, e põe o JSON em `x-sentomaru-signals`, que
entra na assinatura (H3, `Profile.optionalHeaders`). Um `x-sentomaru-signals` posto pelo app prevalece. Política com
`sensitiveOperations` exige o snapshot: sem ele, `SIGNALS_MISSING`. O plugin Flutter usa o coletor em
`collectSignals()`, e o app põe o resultado no cabeçalho, que o interceptor assina. Quem assina por `client.sign(...)` direto passa `optional: ["x-sentomaru-signals":
try SignalsCollector().snapshot().headerValue()]`. O JSON é ASCII imprimível (o resto vai como `\uXXXX`) e um valor
acima de 4096 bytes é `InvalidRequest:HEADER_VALUE`, nunca cortado. O servidor marca `STALE` uma observação com mais de
300 s: colete por requisição, não guarde o snapshot.

**Custo e cache de `root_indicated` (revisão R, M3).** No aparelho, as checagens de jailbreak (21 caminhos, uma
tentativa de escrita fora do sandbox, que o sistema registra como violação de sandbox, e a lista de imagens do `dyld`)
rodam no máximo uma vez a cada 60 s por processo (`RootCheckCache`, compartilhado por todo `SignalsCollector()`). A
observação guardada mantém o `observedAt` da checagem real, nunca carimbado de novo: pode ficar até 60 s antes do
`collectedAt` do snapshot. Isso está dentro do frescor do servidor, porque o `SignalsValidator` marca `STALE` por
`observedAt` de cada observação (mais de 300 s) e não por `collectedAt`. Uma regra de política com `maxSignalAgeSeconds`
compara só o `collectedAt`, que é sempre a hora desta coleta: uma regra com `maxSignalAgeSeconds` menor que 60 **não**
garante essa idade ao `root_indicated`, que pode ter até 59 s. E um jailbreak ou hook carregado depois da última
checagem pode passar sem ser visto por até 60 s. O TTL é fixo. Medido no host macOS (Mac do autor, Apple silicon, build
debug do `swift test`, `SENTOMARU_BENCH=1 swift test --filter testRootCheckCostOnTheHost`; sem a variável ou como root o teste é pulado; mesmas checagens com o disco e o `dyld` reais): sem cache, mediana
de cerca de 11 ms por coleta (máximo de 16 ms em 20); com cache, cerca de 0,013 ms. Não medido em iPhone.

**Limites.** Os sinais são `client_observed` e evadíveis: um processo instrumentado (Frida, tweak de jailbreak) muda
qualquer valor antes da assinatura, e a assinatura prova só que o snapshot saiu do processo que guarda a chave.
`NOT_DETECTED` quer dizer "não detectado nesta coleta", nunca aparelho íntegro. Jailbreak escondido (rootless com
ocultação) não é visto. Sem consulta de esquemas de URL (`cydia://`): pediria UIKit, a thread principal e
`LSApplicationQueriesSchemes` no app. Não é um detector de depurador nativo além do `P_TRACED`. Roda na thread que
chama e nunca lança: uma checagem que falha custa só a sua capacidade. O `durationMs` vem do relógio de parede (`Date`),
não de um relógio monotônico: uma mudança de hora durante a coleta pode distorcê-lo. Nenhuma API de motivo
obrigatório da Apple (`PrivacyInfo.xcprivacy` inalterado): `fileExists`, `sysctl` `KERN_PROC_PID`, `dyld` e
`Date`.

**Catálogo 1.7.0.** Os ids, versões e estados são os do catálogo, e o `catalogVersion` do snapshot é `1.13.0` (o 1.13.0 só acrescentou `location_mock` e `call_active`, Android; o 1.8.0 a 1.11.0 só acrescentaram ids e indicadores Android (sinais de aparelho, de tela e de toque injetado); o 1.12.0 declara `ios` em `screen_shared`, opt-in por `snapshot(screen: true)`; o 1.22.0 declara `ios` em `call_active`, opt-in por `snapshot(session: true)`, lido de `CXCallObserver` com `result=active`, `none` ou `partial`). O
`supportedPlatforms` declara `ios` (com `minIosVersion` `15.0`) exatamente nas quatro capacidades que este coletor
responde com valor num iPhone/iPad: `debug_attached`, `emulator_detected`, `root_indicated` e `os_version`, cujas
`limitations` descrevem o iOS. `app_signing_digest` (sempre `UNSUPPORTED`) e `installer_source` (sempre `UNKNOWN`
`reason=not_applicable`) seguem só `android`: são enviados para a política padrão ver as seis, mas não medem nada aqui.
`SignalsTests.testIosPlatformIsDeclaredExactlyWhereTheCollectorHasAValue` cruza o catálogo com o coletor. O servidor
não muda: as seis capacidades presentes bastam para a política padrão
não dar `SIGNALS_MISSING` (teste do servidor, sobre o snapshot de referência
`verification/sdk/vectors/ios-signals-snapshot-v1.json`, conferido pelo `swift test`). Esse vetor é sintético: o coletor
com um ambiente falso de aparelho limpo e hora fixa, não um snapshot de iPhone real. O teste do servidor usa o
`ApiJson.Options` da API, mas não passa pelo endpoint nem pela verificação da assinatura (`SignalsSigned` fixo).

## Coordenada para a regra geográfica (opt-in)

Desligada por padrão. `SentomaruURLSession(client:, location: .system())` faz as operações assinadas levarem o cabeçalho `x-sentomaru-location` (`{"latitude":-23.55,"longitude":-46.63,"accuracyMeters":25}`, até 128 bytes) com a **última posição conhecida** (`CLLocationManager.location`), só enquanto o app já tem a autorização (conferida a cada chamada). O SDK **nunca pede** a permissão nem acrescenta `NSLocationWhenInUseUsageDescription`: o app decide e explica ao usuário. O cabeçalho entra no `Signature-Input` quando presente (integridade em trânsito, não prova de lugar) e a localização simulada não é detectada pelo servidor. O backend do integrador também deve mandar `clientCountry`. Sem prova em aparelho. Documentação completa, aviso de privacidade modelo e limites: o guia de localização do SDK (entregue com a documentação do integrador).

## Cadência de toque para o Fraud (opt-in, desligado, F-04e)

`SentomaruBehaviorMonitor` calcula, no aparelho, agregados de cadência e força dos toques **das telas que o app marca** (login, pagamento) e os
entrega ao app (`snapshot()` e `toJson()`); o SDK não envia nada. Desligado por padrão: sem `SentomaruBehaviorMonitor.shared.enable()` nada é
guardado. O app chama `onTouchesBegan(_:)` do `touchesBegan` (ou `sendEvent`) da tela marcada e o backend do integrador põe o JSON em
`behaviorSignals` da avaliação do Fraud. Guarda só o intervalo e a força de cada toque, em memória, no máximo 64, numa janela de 5 min; menos
de 10 intervalos devolve `nil`. Sem coordenada, texto, id nem hora absoluta. Se o aparelho não informa força (a maioria dos iPhones), o campo
`touchPressureVariance` sai do JSON em vez de ir como zero. É dado comportamental: trate-o como dado pessoal no aviso de privacidade do app;
é evidência consultiva (modo observe), nunca motivo único de negação, e fraca contra automação com jitter e contra tecnologia assistiva.
Não coleta entrada injetada nem automação de acessibilidade. Sem prova em aparelho.

## Primeiro app: do pacote à inscrição (e onde o Simulator para)

Medido em 30/11/2026 com um app novo (`docs/sdk/provas/esforco-integracao-ios-nativo-2026-11-30.md`).

1. **Pacote.** No Xcode, "Add Package Dependencies" > "Add Local" apontando para `sdk/ios`, produto `Sentomaru` (o
   `SentomaruCore` vem junto e é reexportado). Mínimo iOS 15.
2. **Todas as chamadas do cliente são `async throws`**: `try await client.state()`, `sessionId()`, `enroll`, `sign`.
3. **O desafio do backend não é o `EnrollmentChallenge` pronto.** O backend devolve `challengeId`, `challenge`,
   `attestationChallenge` (base64 padrão) e `expiresAt` (ISO 8601 com fração e fuso, como `2026-11-30T04:02:04.481049+00:00`).
   Monte o objeto com `try EnrollmentChallenge(id: challengeId, token: challenge, attestationChallenge: Data(base64Encoded:
   attestationChallenge)!, expiresAt: data)`. O inicializador recusa `token` que não seja 32 bytes em base64 e
   `attestationChallenge` que não tenha 32 bytes (`InvalidRequest:PARAMS`). A chamada do desafio ao backend usa um
   `URLSession` comum, não o transporte do SDK.
4. **Chaves e Keychain.** Um app montado pelo Xcode (assinado "para rodar localmente") abre o Keychain no Simulator. Um
   `.app` montado com `swiftc` e sem assinatura não: `StorageUnavailable` antes de qualquer outra checagem.
5. **O Simulator para em `enroll`**, por desenho: `SentomaruError.unsupported(.APP_ATTEST)` (`DCAppAttestService` não
   funciona no Simulator), e nada é enviado. O app já pediu o desafio ao backend (que o emitiu), mas o backend nunca
   recebe a inscrição. A chave do Secure Enclave nem chega a ser criada. Não há modo de desenvolvimento sem hardware. A
   primeira inscrição aceita exige um iPhone com App Attest, o App ID do app no escopo (`apple_app_id`,
   `TEAMID.bundleid`) e `apple_attest_environment`.
6. **HTTPS.** O transporte só fala `https` com certificado confiável. Para um backend de laboratório com certificado
   autoassinado, `xcrun simctl keychain <aparelho> add-root-cert <cert.pem>` instala a raiz no Simulator.

## Limites

Corpo até 65 536 bytes; vida da assinatura até 60 s; só `https` em host de `allowedHosts`; sem seguir redirect;
`httpBodyStream` recusado (o corpo precisa estar em bytes para o `Content-Digest`); corpo vazio sai sem corpo (GET).
O transporte lê a resposta até 16 KiB e corta a leitura no byte seguinte; espera 15 s por requisição e 30 s no total.
Um `403 session-expired` marca o grant como vencido antes de renovar.
Não espelhados do Android: reinscrição depois de atualizar o app, reatestação e Play Integrity.

## Pinning da chave do servidor (C-03, `Pinning/`)

A CLI `protect` só edita um AAB (Android); não há equivalente de build-time no iOS. Mesma seção `network-pinning`
do perfil que a CLI valida, mesmo formato de pino (`sha256/<base64 do SPKI>`):

```swift
let pins = try SentomaruPins.fromProfileSection(profile["controls"]["network-pinning"])
let session = URLSession(configuration: .default, delegate: PinnedSessionDelegate(pins: pins), delegateQueue: nil)
```

Instale num `URLSession` próprio do app (nunca o do `SentomaruTransport`). Verificação no próprio desafio de
confiança do TLS, antes de qualquer byte do pedido; só a folha é conferida; pino vencido volta à confiança do
sistema. Evento local informativo por `pins.onEvent` (síncrono, chamado no fio do desafio) ou `pins.recentEvents()`.
Não recusa `http://` cru para um host fixado (`URLSessionDelegate` não tem gancho que dispare para uma conexão sem
TLS; a conferência do SPKI em si ainda pega um proxy que termina o TLS com certificado próprio). Sem prova em aparelho real
nem contra handshake de rede: testes contra uma PKI `openssl` descartável e um `SecTrust` construído a partir dela.

## Testes

```sh
cd sdk/ios && swift test
```

- Vetores cross-SDK `verification/sdk/vectors/sdk-vectors-v1.json`: todos os 81 (43 positivos, 38 negativos), com a
  contagem exata conferida; envelopes byte a byte iguais aos do `core-signed-v1.json` (Kotlin).
- Negativos: algoritmo, chave, relógio, corpo, parâmetros.
- Fluxo com fakes (servidor que confere assinatura, corpo, prova da chave anterior e asserção; App Attest falso).
- Keychain num arquivo de keychain criado pelo teste, com serviço aleatório, apagado no fim; o Secure Enclave do host
  quando houver.
- Sinais: cada estado de cada detector com ambiente falso, ids/versões/estados contra o catálogo, JSON igual ao
  snapshot de referência, escape ASCII, limite de 4096, coletor real no host e o cabeçalho assinado pelo
  `SentomaruURLSession` conferido com a chave da instalação.

**Não provado:** sinais num iPhone real (jailbreak não testado em aparelho nenhum) e o caminho Swift direto contra o
servidor; o SDK contra o servidor com a asserção na renovação, simulador, data protection Keychain com entitlement; iPhone e App Attest
real só na evidência offline (acima). O job `sdk-ios` do CI roda no runner `ios-pr`, só em pull request que mexa em `sdk/ios/`,
`verification/sdk/vectors/` ou `verification/attestation/vectors/` e em `workflow_dispatch` (nunca em push ou
agendado), e ainda não rodou.

## Política de estudo v2: o que o app iOS liga (w220-21)

O modelo `contracts/policy/templates/study-v2.json` (o do `sentomaru policy study`) cita sinais opt-in do iOS:
`jailbreak_artifacts`, `dyld_injection`, `native_instrumentation` e `bundle_integrity`. O SDK **não** os coleta sozinho (o
padrão continua desligado: custo, tempo e falso positivo). Numa política **ativa** com `sensitiveOperations`, um iPhone que
não os envia fica em `SIGNALS_MISSING`; na política de estudo (shadow, tudo em `observe`) é só contagem.

Configuração recomendada para quem usa a política v2:

1. `Info.plist`, `SentomaruDeviceSignals`: `["native_instrumentation", "jailbreak_artifacts", "dyld_injection"]`
   (`binary_integrity` fica de fora: o v2 não o cita e todo build de desenvolvimento dá `DETECTED`).
2. `SentomaruDeviceSignals.fromBundle()?.snapshot(bundleIntegrity: .init(bundleId: "<id do app>", teamId: "<team id>"))`: o
   `bundle_integrity` precisa dos valores compilados no app (por isso nenhuma lista do `Info.plist` o nomeia). Sem eles o
   sinal não sai e o iPhone fica sem ele.
3. Ponha o resultado no cabeçalho `x-sentomaru-signals` (`headerValue()`), ou passe `signals:` ao `SentomaruURLSession`.

O app de laboratório (`Lab/EventLab`) já coleta os quatro.

## Sinal `screen_shared` no iOS (opt-in, catálogo 1.12.0)

`SignalsCollector().snapshot(screen: true)` acrescenta `screen_capture` e `screen_shared`. `screen_capture` (catálogo 1.25.0, w220-19) conta os prints feitos com uma tela marcada por `markScreen` à frente: o `ScreenCaptureMonitor` do `SentomaruScreenShield` ouve `UIApplication.userDidTakeScreenshotNotification` a partir do primeiro `markScreen`, e cada leitura zera a janela. `result=captured` (`DETECTED`, `captures` até 9), `none` (`NOT_DETECTED`: houve tela marcada e nenhum print) ou `no_screens` (`UNKNOWN`: nenhuma tela marcada na janela). Não vê print com o app em segundo plano, gravação contínua (é o `screen_shared`) nem foto com outra câmera. Escopo `ALL` (w221-6, catálogo 1.26.0, por opção: `client.screenCaptureScope = .all`): conta também o print sem tela marcada à frente, à parte, em `captures_other` (0 a 9); `none` passa a valer com o app à frente em algum momento da janela. Observa telas que a ficha aprovada não cobria: só ligar depois da revisão de privacidade da ficha do escopo `all` (ficha D20 do escopo `all`). `screen_shared` lido de `UIScreen`: indicador `secondary_display` (mais de uma tela) e `screen_recording` (alguma tela com `isCaptured`: gravação, espelhamento ou AirPlay). **Só na thread principal** (UIKit): em outra thread, ou fora de iPhone/iPad (simulador, Mac), o estado é `UNKNOWN` (`partial`), nunca `NOT_DETECTED`. Só códigos fixos, sem nome de tela nem app. Consultivo: o SDK nunca bloqueia nada. O plugin Flutter repassa `screen:` (`collectSignalsSnapshot(screen: true)`, lido na thread principal, que fica presa até o prazo de 135 ms).

## Sinal `native_hook_indicated` no iOS (opt-in, observe, catálogo 1.26.0)

`SignalsCollector().snapshot(nativeHook: true)` acrescenta `native_hook_indicated` com indicadores próprios do iOS (w220-19).
`inline_trampoline`: os primeiros 16 bytes de `open`, `stat`, `access`, `sysctl`, `getenv`, `dlopen`, `_dyld_get_image_name` e `fopen`
começam com desvio incondicional (`B`; `LDR X16/X17` literal + `BR`; `ADRP` + `ADD` + `BR`) para código fora da imagem da própria
função e do sistema (`dyld shared cache` ou `dyld`). `symbol_rebound` (w221-6, as oito): cada entrada de import das oito na
imagem do SDK e no executável principal, achada pela tabela de símbolos indiretos (`__got`, `__auth_got`, `__la_symbol_ptr`, como o
fishhook acha, aqui só leitura), difere do `dlsym` e cai fora da imagem da função e do sistema (religação no estilo fishhook). O SDK
importa seis delas de propósito. `open` (variádica, o Swift não a importa) e `stat` (referenciá-la é usar uma API de motivo
obrigatório, ver "Manifesto de privacidade") só são conferidas onde uma imagem as importa (código C ou Objective-C do app). `objc_swizzle` (w221-6): a implementação de um de seis métodos da Foundation que os detectores usam
(`-[NSFileManager fileExistsAtPath:]`, `fileExistsAtPath:isDirectory:`, `-[NSBundle bundlePath]`, `-[NSProcessInfo
operatingSystemVersion]`, `isiOSAppOnMac`, `isMacCatalystApp`) cai fora da imagem da classe e do sistema (troca de método por um
tweak). SDKs de analytics e de crash trocam outros métodos (delegate do app, `UIViewController`, `NSURLSession`); um que troque um
desses seis acende (falso positivo não medido em app com SDKs comuns). Só API pública (`dlsym`, `dladdr`, `vm_read_overwrite`,
`_dyld_shared_cache_contains_path`, os cabeçalhos Mach-O lidos no lugar e o runtime Objective-C). O SDK só lê a própria memória, e
um endereço ruim vira erro, nunca falha do app. Fora de
iPhone/iPad (simulador incluso, que roda a libsystem do Mac) o estado é `UNKNOWN` `partial=not_ios_device`. Um símbolo que não
resolve ou uma leitura que falha dá `UNKNOWN` com `partial`. Só códigos fixos, nunca endereço nem nome de imagem ou de função.
Não vê hook no próprio `dlsym`/`dladdr` ou no runtime Objective-C, trampolim depois dos 16 bytes, religação em outra imagem nem
troca de método fora da lista. Um sanitizer ou perfilador que intercepta essas funções acende. Custo medido: 0,16 ms por varredura
no host (a primeira, fria, perto de 1 ms: o `dladdr` de cada endereço do sistema é guardado depois); aparelho não medido.

Dois limites da religação, sem como separar na memória do processo:

- **Falso positivo com o SDK em framework dinâmico** (`use_frameworks!`, comum em React Native e Flutter): se o executável
  principal do próprio app define um símbolo com o mesmo nome de um dos oito, e o framework do SDK liga a ele, o ponteiro fica
  fora do sistema e da imagem da função, e `symbol_rebound` acende. É a mesma forma de uma troca feita por código embutido no app.
- **Falso negativo com o hook na mesma imagem**: um ponteiro que aponta para a própria imagem que importa é tratado como stub
  preguiçoso ainda não ligado e pulado, sem `partial`. Um hook compilado dentro dessa imagem não é visto.

Nenhum dos dois foi medido em aparelho; o sinal continua consultivo (observe).

## Manifesto de privacidade (`PrivacyInfo.xcprivacy`)

O SDK usa uma API de motivo obrigatório da Apple: `UserDefaults`, com o motivo `CA92.1` (ler e gravar o que só o próprio app
acessa): o marcador de instalação e o registro do principal. O manifesto está em `Sources/Sentomaru/PrivacyInfo.xcprivacy` e vai
empacotado pelo SwiftPM, pelo CocoaPods (`Sentomaru_privacy`) e pelo pod do Flutter; `PrivacyManifestTests` falha se o código
usar uma API da lista sem declaração. Quem passar um `UserDefaults` de app group ao SDK precisa declarar também `1C8F.1` no
manifesto do app. Documentação da Apple:
<https://developer.apple.com/documentation/bundleresources/describing-use-of-required-reason-api>.

`stat` não é usada: nenhum motivo aprovado descreve guardar só o endereço dela como isca. No pacote da Unity (biblioteca
estática) o manifesto **não** vai junto: a documentação da Unity não confirma que um manifesto ao lado de uma `.xcframework`
estática seja incorporado; o app declara `UserDefaults` `CA92.1` no próprio manifesto, e isso falta medir.

### Dados coletados

"Coletar", para a Apple, é enviar para fora do aparelho de um modo que permita acesso por mais tempo que o necessário para
atender a requisição na hora (<https://developer.apple.com/app-store/app-privacy-details/>, lido em 22/12/2026). Os tipos estão
em <https://developer.apple.com/documentation/bundleresources/describing-data-use-in-privacy-manifests>.

| O que sai por iniciativa do SDK | Para onde | No manifesto |
|---|---|---|
| `deviceId` (UUID no Keychain), na inscrição e na rotação, por padrão | rota do app, depois o Sentomaru, que guarda um pseudônimo com chave enquanto a instalação existir | `DeviceID`, ligado, sem rastreamento, funcionalidade do app |
| chave pública, `keyId` e objeto do App Attest | idem; ficam no registro da instalação | coberto por `DeviceID` (identificam a instalação no aparelho) |
| coordenada (`location:`, só se o app ligar) | idem | não declarada: usada na avaliação e não guardada (`contracts/policy/geo-condition-v1.md`) |
| sinais do aparelho (`signals:`, só se o app ligar) | idem; ficam na avaliação | **pendente de decisão** sobre o tipo (`OtherDiagnosticData` ou `OtherDataTypes`) |

O SDK não envia id de usuário, conta, e-mail nem identificador de publicidade, e não rastreia. O que o próprio app envia ou
guarda é declarado no manifesto do app. Quem liga `signals:` deve declará-los no app enquanto a linha acima estiver pendente.

## Espera pedida pelo servidor na reatestação

Um `429` ou `503` com `Retry-After` fica guardado na memória (no máximo 24 h): até o prazo, `reattest` responde o mesmo
`.notNow` com os segundos que faltam, sem requisição. Se a resposta de um envio se perder depois de o servidor consumir o
desafio, o app não fica sabendo do resultado (o servidor pode ter `passed`); a chamada seguinte recebe `429` e o SDK espera o
prazo, sem laço de tentativas. O processo novo esquece a espera e pergunta ao servidor.

## Chave transacional com presença humana

`TransactionSigner` assina uma operação por vez com uma chave P-256 do Secure Enclave cujo uso exige a pessoa a cada vez
(`.biometryCurrentSet`, ou `.userPresence` com biometria ou senha do aparelho) e devolve o valor de `x-sentomaru-tx-signature`
(`sentomaru-tx-v1.<nonce>.<assinatura>`, mesmos bytes e mesmo vetor do Android e do servidor). O app coloca o valor na requisição,
junto do `x-sentomaru-operation-id` (mesmo valor em todo retry), e `SentomaruClient.sign(..., optional:)` o cobre pela assinatura
RFC 9421 (o servidor recusa o cabeçalho não coberto). O alias vem de `SentomaruClient.installationAlias()`.

- **Reinscrição em duas fases (Shield #5 da revisão cruzada de 4/11).** `stageKey(biometricOnly:)` cria a chave nova sob o rótulo provisório `<alias>.tx.pending` e devolve a SPKI para o `POST transaction-keys`; a chave que assina (`<alias>.tx`) **não é tocada**. O app chama `commitKey()` só depois do `201` do servidor (a nova substitui a antiga) e `abortKey()` se o servidor recusar ou a chamada for abandonada. Antes, a criação apagava a chave antiga antes de o servidor aceitar a nova, e um erro de rede deixava o app sem chave. `commitKey()` sem chave provisória é `notEnrolled`; `discard()` apaga as duas. No Flutter: `createKey()` só prepara, `commitKey()` e `abortKey()` fecham (`txKeyCreate`, `txKeyCommit`, `txKeyAbort`), com os mesmos códigos fechados `Transaction:<CASE>` da ponte Android; nenhum código novo.
- Cancelar o prompt é `TransactionError.cancelled`, recuperável: nada é gasto e a chave da instalação não é tocada.
  `keyInvalidated` (nova biometria cadastrada, com `biometryCurrentSet`) pede nova chave.
- **Limite:** Secure Enclave userPresence protege a chave no aparelho, mas a Apple não atesta o controle de acesso; o servidor não consegue provar presença. A inscrição `transaction-keys` de uma instalação iOS aceita só a classe `advisory-ios` (sem cadeia de atestação, `attestationStatus: "unattested"`): a assinatura é verificada (formato, bytes, nonce), mas é evidência consultiva e **nunca satisfaz** `requiresUserPresenceSignature` (`403 tx-key-auth-not-hardware-enforced`). Não há promessa de presença para iOS. Não provado em aparelho (o prompt biométrico não foi exercitado).


### Confirmação na tela do SDK e resumo exibido (tx v3; operações sem valor, #833)

`TransactionSigner.confirmAndSign(operationId:body:summary:confirmation:)` mostra o resumo na tela do SDK
(`ProtectedTransactionConfirmation`) e, só depois do "Confirmar", assina um cabeçalho v3 sobre o corpo e o hash do resumo exibido.
Além do pagamento (`TransactionSummary`), a sobrecarga com `OperationSummary` assina duas operações sem valor (contrato
`operation-summary-v1`): `.pixKeyChange(PixKeyChangeSummary)` (troca de chave PIX; `PixKeyType` no formato estrito do DICT, sem
apelido nem normalização) e `.operationApproval(OperationApprovalSummary)` (aprovação genérica com código de ação). A tela mascara
só o CPF e a chave aleatória e diz que parte da chave está oculta; uma ação sem rótulo em `ConfirmationTexts.actionLabels` aparece
pelo código. `ConfirmationScreen.of(_:_:)` diz o que a tela desenha e é testável fora do UIKit. Textos padrão em português; o app
passa os de inglês e espanhol. Chame só quando o `status` listar o perfil em `summaryKinds`. A cópia em `sdk/cordova/ios` acompanha
(`scripts/vendor-ios.mjs`). Testes de unidade no vetor (`OperationSummaryTests`); nada em iPhone.

## Cadeia de prova offline

`SentomaruClient.sealOfflineOperation(permit:operationDigest:)` sela uma operação feita sem cobertura, com os mesmos bytes e os mesmos vetores
do servidor (`contracts/sdk/offline-proof-chain-v1.md`, `contracts/sdk/offline-proof-chain-v1-vectors.json`). O `permit` vem de
`OfflinePermit.parse(_:)` sobre a resposta `201` de `offline-permits`; o pedido do permit é `offlinePermitRequest(targetURI:)` (assinado, operação
`offline_permit`, corpo vazio). Selar não faz chamada de rede, não precisa de grant vivo e só precisa da chave da instalação. Online, com o grant
renovado, `reconcileOfflineChainRequest(targetURI:permit:seals:)` devolve o pedido assinado (operação `offline_reconcile`) que o backend do
consumidor encaminha; o veredito volta ao consumidor, nunca ao app. Permit vencido, lote cheio e digest que não tem 32 bytes são `OfflineError`,
nunca um selo; a falha de gravação do estado não consome número de sequência.

**O que o iOS expõe, e o limite:**
- Relógio monotônico: `CLOCK_MONOTONIC` (`mach_continuous_time`: conta o sono, recomeça no boot). É ajustado pelo NTP (partes em 10^4), muito abaixo da tolerância de deriva do permit.
- Contador de boot: o iOS **não tem** equivalente público ao `BOOT_COUNT` do Android. O SDK lê o `sysctl kern.bootsessionuuid` (UUID novo a cada boot, independente do relógio de parede) e o converte num contador que ele mesmo guarda no Keychain (`ThisDeviceOnly`). O contador conta os boots **vistos pelo SDK**: dois boots sem nenhum selo no meio contam como um (só o crescimento importa ao servidor). Sem o sysctl, todos os selos levam `0xFFFFFFFF` (indisponível) e, desde o contrato v1.19 (D-26, 8/11/2026), o servidor **recusa** a cadeia (`offline_chain_broken`): é preciso um permit novo quando o contador voltar a ser legível; trocar de disponível para indisponível no meio de um permit é `OfflineError.clockUnavailable`.
- Não provado em aparelho: o `sysctl` num iPhone real, o contador de boot após um reinício real e o relógio de parede alterado pela pessoa. Os testes usam relógio e chave de software, e o `sysctl`/`CLOCK_MONOTONIC` só foram exercitados no Mac. A cadeia não prova que o conteúdo é verdadeiro e não protege a cauda (contrato, seção 1).

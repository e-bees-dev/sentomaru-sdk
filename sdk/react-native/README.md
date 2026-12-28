# Sentomaru for React Native

Typed JavaScript layer over the Android SDK. It adds no method, default or retry: each function maps to one method of
`contracts/sdk/hybrid-bridge-v1.json` and goes through the single native entry `call(method, args)` of the module in
`android/`. Fachada: `src/bridge.ts`; TurboModule spec: `src/NativeSentomaru.ts`; errors: `SentomaruError.code` carries the
contract's stable code.

- `body` (sign) and the result of `sealedLoad` cross the bridge as Base64; the facade converts, you pass `Uint8Array`.
- Tests: `npm test` (Node 22+, parity with the contract, fake native). Types: `npm run typecheck` (needs `typescript`).
- `example/App.tsx` is a sketch. It was not built or run.
- Not published to a public registry. The iOS native module lives in `ios-bridge/` and is built into the lab app `app/ios`; no device proof yet (see `docs/sdk/provas/react-native-ios-build-2026-11-29.md`).

## Installing from a `file:` path or a symlink (Metro)

A `file:` dependency, or any symlink that points outside the app's Metro root, needs `watchFolders` with the plugin's real
path in `metro.config.js`. Without it Metro drops the import **silently**: the bundle builds, the module is not in it, and
the app crashes at first use with `Requiring unknown module "undefined"` (release and debug alike; R8 is not involved).

```js
const path = require('path');
const sdk = require('fs').realpathSync(path.join(__dirname, 'node_modules/@ebees/sentomaru-react-native'));
const config = { watchFolders: [sdk], resolver: { nodeModulesPaths: [path.join(__dirname, 'node_modules')] } };
module.exports = mergeConfig(getDefaultConfig(__dirname), config);
```

Check: the release bundle must contain `Sentomaru native module is not linked` (a string from `src/index.ts`). Seen in a
lab app on React Native 0.76.9 / Metro 0.81.5; with a registry install (no symlink) the problem does not arise.

## Garantia de inscrição portátil: `EnrollmentAssurance` (D-W-port)

Decisão de projeto (11/11/2026): a lógica de "garantir a inscrição" (reaproveitar instalação, rotacionar depois de
atualização do app no Android D-04b, reinscrever só quando necessário) passa a morar nos SDKs. `EnrollmentAssurance`
(`src/enrollmentAssurance.ts`) é essa lógica, portada dos SDKs Android e Flutter — mas, ao contrário deles, é
TypeScript puro por cima da fachada já existente (`createSentomaru`'s `state`/`reenrollmentReason`/`enroll`/
`rotate`/`reset`/`sessionId`): a ponte nativa (`bridge.ts`, `sdk/hybrid-core`, `sdk/ios-hybrid-core`) não ganhou
nenhum método novo, seguindo a mesma regra que já valia pra `bridge.ts` ("a hybrid layer adds no method, no
default and no retry") — a decisão mora uma camada acima.

```ts
import { Sentomaru } from '@ebees/sentomaru-react-native';
import { EnrollmentAssurance } from '@ebees/sentomaru-react-native/src/enrollmentAssurance.ts';

const assurance = new EnrollmentAssurance(Sentomaru, secureStore, mirrorStore);
const result = await assurance.ensureEnrolled(subject, tenant, (s, t) => myBackend.fetchChallenge(s, t));
if (!result.current) return; // uma chamada mais nova (outro sujeito/tenant) já venceu
const sessionId = result.sessionId ?? (await Sentomaru.sessionId()); // null = nada mudou
```

**Sem dependência nova.** Diferente do Flutter (`flutter_secure_storage`) e do Android (`androidx.security:
security-crypto`), este pacote não tem hoje nenhuma dependência de runtime, e não existe uma biblioteca de
armazenamento seguro dominante no ecossistema React Native — por isso `EnrollmentAssurance` recebe `secureStore` e
`mirrorStore` (interface `PrincipalStore`: `read`/`write`/`delete` assíncronos) injetados pelo app, em vez de
embutir uma escolha. Combinação de referência (não incluída aqui, o app escolhe a sua):
`react-native-keychain` (seguro) + `@react-native-async-storage/async-storage` (cópia de reserva) — a mesma relação
de "cópia de reserva contra perda de chave" dos outros dois ports.

**`principalOf`** usa um SHA-256 escrito à mão (sem dependência, conferido contra os vetores do NIST): o Hermes não
garante `crypto.subtle` sem um polyfill, mesma razão pela qual `bridge.ts` já escreve Base64 à mão em vez de usar
`Buffer`.

**Achado corrigido de passagem:** `EnrollOptions.challenge` em `types.ts` era tipado `string` — nunca teria
funcionado contra a ponte nativa de verdade, que espera um objeto (`id`, `token`, `expiresAtEpochMs`,
`attestationChallengeB64`, exatamente como `SentomaruBridge.parseChallenge`/`HybridBridge.enrollmentArguments`
leem). Corrigido para `EnrollmentChallenge` (nova interface em `types.ts`); nada neste pacote testava isso contra a
ponte real antes.

**Provado:** `test/enrollmentAssurance.test.ts` (modelo: `bridge.test.ts`), com uma fachada `Sentomaru` falsa e
`PrincipalStore`s em memória — todas as decisões acima, "o mais recente vence" (aqui, mais simples que no Android:
o agendamento por microtask do JavaScript garante que a chamada mais antiga nem chega a pedir desafio, sem precisar
de thread real), o hook de migração, o guarda de reinstalação (e que ele não gasta um `reset()` à toa numa
instalação Android nova, achado nesta própria bateria de testes). `tsc --noEmit` limpo. **Não provado:** aparelho
real, ponte nativa real (Android ou iOS), servidor real, `react-native-keychain`/`AsyncStorage` de verdade.


## Signals header: `signalsHeader`

Not a bridge method (the facade stays one method per contract method): a helper over `collectSignalsSnapshot`, like `SignalsHeaderAsync` in the .NET facade. `signalsHeader(sdk, { rasp, expectedSignerDigests })` collects a snapshot and returns the value of `x-sentomaru-signals` in the wire format the server validates (fixed member order, sorted detail keys, printable ASCII, UTC instants, `state` in capitals; over 4096 characters is an error, never cut). `expectedSignerDigests` is the app's expected signing digest(s), passed through unchanged. Pass the value in `optional` of `sign` (`mergeSignalsOptional`) and send it on the request unchanged.

**`rasp: true` needs the `signals-rasp` artifact in the host app.** Declare it in the app module (`android/app/build.gradle`), with the same version as the bridge's `sentomaruSdkVersion` (the bridge already puts the SDK's Maven repository on every project of the build):

```gradle
dependencies {
    implementation "br.com.ebees.sentomaru:signals-rasp:1.0.0-rc.6"
}
```

Without it the RASP detectors still run, but `root_artifacts` cannot see the root managers (the `<queries>` live only in this artifact): it reports `partial=root_package` (the check did not run), never `NOT_DETECTED`. Do not strip its `<queries>` in the manifest merge (`tools:node="remove"`) while keeping the artifact. The bridge does not depend on it on purpose: it declares `<queries>` for the root-manager packages, so it stays the app's choice. The signed Maven set of 1.0.0-rc.5 does not carry it; the set from the first version after the fix does.

**Sensitive operations and `expectedSignerDigests`.** When the operation is listed in the scope policy's `sensitiveOperations` and the policy cites a client signal that the snapshot does not carry, the server adds the built-in rule `builtin_sensitive_signals` (challenge, priority 0, reason `SIGNALS_MISSING`) and the adapter answers `401 challenge-required` with no `challengeKind`. The three app-integrity signals (`app_signer_mismatch`, `installer_class`, `code_integrity`) enter the snapshot only when the app asks for them, and `app_signer_mismatch` is `NOT_DETECTED` on a healthy app only with the `expectedSignerDigests` list (lowercase hex SHA-256 of the certificate that signs the app; more than one during a rotation). So if the scope policy cites `app_signer_mismatch` (the lab policy's `rule_deny_app_mismatch` does), an app that does not ask for that signal gets `401 challenge-required` on every sensitive operation, even on a healthy device with a valid signature. Operations outside `sensitiveOperations` are not affected; if the policy does not cite these signals the list is optional. Ask the scope owner which signals the policy cites before going to production. Measured on 28/11/2026 on an Android test device: without the list, the lab's two sensitive operations returned `401 challenge-required`; with it, 200.

## Pinning da chave do servidor no Android (G14, sem prova em aparelho)

Nativo, não JavaScript: o módulo de rede do React Native (`fetch`, `XMLHttpRequest`) pede o cliente OkHttp uma vez, ao
subir. Instale a fábrica no `MainApplication.onCreate`, antes do React Native, com a seção `network-pinning` do perfil
`protect` (a mesma que a CLI lê), em JSON:

```kotlin
SentomaruPinnedOkHttpClientFactory.install(this, secaoNetworkPinningJson)
```

A fábrica monta o cliente que o React Native montaria (`OkHttpClientProvider.createClientBuilder`) e aplica
`SentomaruNetworkPins`: `CertificatePinner` do OkHttp com `pins` e `backupPins` enquanto o pin-set vale; `http` e host
com ponto final recusados sempre (`SentomaruPinningRefusedException`). Seção malformada: `IllegalArgumentException`
com o caminho do campo. Só o cliente do módulo de rede; WebSocket, imagens, WebView e bibliotecas com cliente próprio
não passam por ela (o iOS tem seção própria abaixo). A expiração é lida quando o cliente é montado; com domínios aninhados o OkHttp
aceita a união dos pinos das duas entradas. Testes de host em `sdk/capacitor/android/src/test/.../hybrid/SentomaruNetworkPinsTest.kt` (o código está no `hybrid-core`, aqui por `typealias`) (a cola com o React Native não tem teste); prova:
`docs/sdk/provas/pinning-rn-flutter-http-testes-2026-12-14.md`.

## Pinning da chave do servidor no iOS (G14, #754): código e teste de host, sem prova em aparelho

No `AppDelegate`, antes do React Native, com a mesma seção `network-pinning` em JSON:

```swift
try SentomaruReactNativePinning.install(profileSectionJson: secaoNetworkPinningJson)
RCTSetCustomNSURLSessionConfigurationProvider { SentomaruReactNativePinning.sessionConfiguration() }
```

A configuração põe o `SentomaruPinnedURLProtocol` primeiro na sessão do `RCTHTTPRequestHandler` (`fetch`,
`XMLHttpRequest`). Para um host da seção: `http` e ponto final recusados sempre (`SentomaruPinningRefusedError`, mesmo
`reason` e mensagem do Android), e, enquanto o pin-set vale, o desafio TLS decidido pelo `PinnedSessionDelegate` do SDK
iOS. Seção malformada: `SentomaruPinsFormatError` com o caminho do campo. Expiração à meia-noite UTC. WebSocket,
imagens, WebView e bibliotecas com `URLSession` própria ficam fora. Testes de host em
`sdk/ios-hybrid-core/Tests/SentomaruHybridCoreTests/PinningTests.swift` (sem rede; o código está no `SentomaruHybridCore`, aqui por `typealias`); a cola com o React Native, o
handshake TLS pelo protocolo, o simulador e o aparelho não têm prova: `docs/sdk/provas/pinning-rn-ios-testes-2026-12-16.md`.

## Assinatura de transação, resumo sem valor, offline e geografia (Android e iOS, #833 e #840)

Extensões do contrato `hybrid-bridge-v1` (`androidExtensions`), no Android e, desde a w221-4, no iOS (núcleo `sdk/ios-hybrid-core`, porte da ponte iOS do Flutter). No iOS: `txKeyCreate` devolve a chave pública (SPKI DER) e ignora `challenge` e `strongBox`; `cancelLabel` e o `biometricOnly` de `txSign`/`txConfirmAndSign` são ignorados (a classe é a da chave, definida no `txKeyCreate`); sem tela para apresentar, `txConfirmAndSign` responde `Transaction:UNAVAILABLE`; o servidor trata a chave iOS como evidência consultiva, nunca como prova de presença. Um resumo com campo fora da lista do perfil é recusado (`Transaction:INVALID_SUMMARY`) antes de mostrar qualquer coisa. Prova só de teste de host (`swift test`), sem iPhone.

```ts
const body = await Sentomaru.txKeyCreate({ challenge });           // corpo do POST transaction-keys; depois txKeyCommit() ou txKeyAbort()
const header = await Sentomaru.txConfirmAndSign({
  operationId, body: requestBody,
  summary: { kind: 'pix_key_change', keyType: 'CPF', newKey: '12345678909', holderName: 'Titular do DICT' }, // ou operation_approval; sem `kind` = pagamento
});                                                                 // vai em `optional` do sign como x-sentomaru-tx-signature
```

O resumo é mostrado na tela protegida do SDK e só depois da confirmação a pessoa autentica; o que ela viu é o que o cabeçalho v3 cobre. Sem `FragmentActivity` em primeiro plano nada é mostrado nem assinado (`Transaction:UNAVAILABLE`). A assinatura prova que alguém que desbloqueia o aparelho estava presente, não que leu a tela. `offlineSeal` e `offlineReconcileBody` dão a cadeia de prova offline (`offline-proof-chain-v1`). `encodeLocationHeader`, `locationHeaderFor` e `mergeLocationOptional` montam o cabeçalho opt-in `x-sentomaru-location`. Teste de host, sem aparelho (matriz de capacidade, seção "Permissão offline e alerta geográfico").

## Message for the end user

`userMessage(situation, locale?, overrides?)`, `userMessageForCode(code, ...)` and `SentomaruError.userMessage(locale?, overrides?)` give the fixed text that tells the user some critical operations are blocked until approval (`pt-BR`, `en`, `es`; contract `contracts/sdk/user-message-v1.md`). It carries no code, reason or detection detail; the host may override the text per language. A code that is not a block (cancelled, not initialized, bad configuration or request, unknown) gives `null`: the app decides. Codes and behaviour do not change.

```ts
try {
  await sentomaru.renewSession();
} catch (e) {
  if (e instanceof SentomaruError) {
    const text = e.userMessage();                                 // device locale; null when e.code is not a block
    const custom = e.userMessage('pt-BR', { 'pt-BR': 'Texto do app.' }); // override per language
  }
}
```

Which codes are a block (4 situations: `attestation_failed`, `enrollment_pending`, `unavailable`, `verification_denied`): full map in `contracts/sdk/user-message-vectors-v1.json` (`mobileCodes.map`).

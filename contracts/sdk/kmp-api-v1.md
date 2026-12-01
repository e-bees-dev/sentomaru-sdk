# Contrato `kmp-api-v1` (módulo Kotlin Multiplatform)

- **Estado:** rascunho (K2 e K3 de [`docs/sdk/kmp-desenho.md`](../../docs/sdk/kmp-desenho.md)); Android e iOS implementados. Em aparelho, nada foi provado.
- **Regra:** este contrato **referencia** [`hybrid-bridge-v1.json`](hybrid-bridge-v1.json), não o copia. O módulo KMP não acrescenta método, valor padrão nem
  retry ao SDK nativo; método novo é mudança do `hybrid-bridge-v1` primeiro.
- **Versão:** a do SDK nativo (`sentomaru.sdkVersion`), exata: o KMP `X` embrulha o SDK nativo `X`. Um teste do módulo compara os dois `gradle.properties`.

## Métodos (subconjunto simétrico do contrato)

`state`, `enroll`, `rotate`, `sign`, `renewSession`, `sessionId`, `reset`, `collectSignals`, `collectSignalsSnapshot(rasp, expectedSignerDigests)`: todos `suspend`, em ordem serial por cliente (o `sign` renova a sessão se
estiver vencida e assina, sem nada no meio, como a ponte). Fora do módulo, por assimetria ou escopo (decisão 6 do dono):
`reenrollmentReason`, `sealed*`, `strongBox`, `playIntegrityCloudProjectNumber`. A reatestação (`reattestationDue`, `reattestIfDue`, `reattest`) não é da API comum: é `ReattestationCapable`, só em `androidMain` (K8, 26/11/2026). O código comum faz `client as? ReattestationCapable`; o cliente só a responde se criado com `createSentomaruClient(config, context, AndroidReattestationConfig(challengeUrl, submitUrl, minIntervalSeconds))` (rota recusada pelo SDK = `ConfigurationError`); sem as rotas, `InvalidRequest:PARAMS`, o código da ponte para "não configurado". O resultado é `ReattestationOutcome` (`Completed`, `NotNow`, `Refused`), consultivo, nunca autorização. Roda em trabalhador próprio, que não bloqueia `sign`. Provado só com a instalação nova e o mapeamento de resultados; o fluxo com servidor e Play Integrity não foi exercitado.

`collectSignalsSnapshot` (K7a, 24/11/2026) devolve `SignalsSnapshot(collectedAt, durationMs, observations)`. No Android coleta os detectores padrão, os de RASP (`rasp = true`) e os de integridade do app (lista de digests SHA-256; um digest que o SDK recusa é `ConfigurationError`), com o mesmo prazo da ponte híbrida. **No iOS não existe verificação de assinatura do app nem RASP**: com qualquer um dos argumentos os ids exclusivos do Android voltam `unsupported` e os digests nunca são lidos. O cabeçalho `x-sentomaru-signals` (K7b, 24/11/2026): `SignalsHeader.encode(snapshot)` e `SentomaruClient.signWithSignals(...)` (extensão em Kotlin comum, sem tocar o SDK nativo) montam o valor no formato de fio de `signals-observation-schema-v1`, o mesmo texto dos encoders nativos e do Cordova (membros em ordem fixa, chaves de `detail` ordenadas, ASCII imprimível, instantes UTC com milissegundos, `state` em maiúsculas, no máximo 4096 caracteres; maior que isso é `InvalidRequest:HEADER_VALUE`, nunca cortado). `signWithSignals` coloca o cabeçalho nos `optionalHeaders` da assinatura (é o que o cobre) e o devolve junto dos cabeçalhos assinados; um `x-sentomaru-signals` do chamador é `InvalidRequest:HEADER_NAME`. `SignalsHeader.CATALOG_VERSION` é igual à versão de `signals-catalog-v1.json` (teste de host).

## Tipos e erros

- `bytes` é `ByteArray` (sem Base64: ele só existe na ponte de texto, então os vetores `bytes`/`bytesRejected` de `hybrid-bridge-v1-vectors.json` não se aplicam aqui). Os vetores `snapshots` e `screenCapture` do mesmo arquivo se aplicam e são lidos por `HybridBridgeVectorsTest` (o que `collectSignals` faz de uma observação nativa é o `reply` do vetor).
- `SentomaruException.code` é o código estável do SDK nativo, repassado sem reescrita (`NotEnrolled`, `InvalidRequest:PARAMS`, `ServerRejected:SUSPENDED`...), ou um código desta camada:
  `ConfigurationError` (configuração recusada pelo SDK) e `ChannelError` (qualquer outra falha). Nunca corpo de servidor nem valor de requisição.
- `enroll(requiresHardware = true)`: no iOS é recusado com `InvalidRequest:PARAMS` (App Attest nunca é `hardware`); no Android é permitido.
- iOS: `initialize` do SDK nativo é assíncrono, então o cliente se inicializa na **primeira chamada**; uma configuração recusada aparece então como `ConfigurationError`, e não na criação. O `NSError` da fachada tem `localizedDescription` igual ao código estável.
- `createSentomaruClient`: um cliente por escopo no processo (regra do SDK nativo); o mesmo escopo com outra lista de hosts é `InvalidRequest:PARAMS`.

## Testes

`sdk/kmp/sentomaru-kmp`: `iosSimulatorArm64Test` (Kotlin/Native → fachada `@objc` → SDK Swift: `ConfigurationError`, `StorageUnavailable` do Keychain sem entitlement, `requiresHardware` recusado) e `sdk/kmp/ios-bridge` (`swift test`, 9 casos sobre o SDK com *seams* em memória); `commonTest` (tipos) e `androidHostTest` (cliente sobre o SDK real com armazenamento em memória: estado, `sign` sem inscrição, `renewSession` sem rota,
validação de configuração, métodos ⊆ `hybrid-bridge-v1.json`, versão única). Não cobre atestação nem rede.

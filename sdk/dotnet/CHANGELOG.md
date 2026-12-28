# Changelog

## 1.0.0-rc.6 (pré-release, preparada em 27/12/2026; não publicada)

Candidata: **não vai a cliente externo**. Sobe com o trem alinhado dos SDKs para `1.0.0-rc.6`.

- **#945 (`sentomaru-tx-v3` em `Sentomaru.Desktop`):** `Profile.cs` passa a aceitar `x-sentomaru-tx-signature` no formato `sentomaru-tx-v3`.
- Plano 44, F1-6 (aditivo, nada publicado): `CollectSignalsSnapshotAsync(virtualized: true)` acrescenta `app_virtualized` no Android; no iOS o id volta `unsupported`,
  nunca "limpo". A assinatura anterior continua: o binário compilado contra ela não precisa mudar. Nada em aparelho.

## 1.0.0-rc.5 (pré-release, preparada em 23/12/2026; não publicada)

Candidata: **não vai a cliente externo**. Os itens abaixo mudaram desde a árvore em `1.0.0-rc.1`: o .NET nunca foi publicado; o que não diz o contrário não foi provado em aparelho físico.

- #914 (só Android, nada publicado; catálogo de sinais 1.27.0): **visibilidade herdada.** O manifesto da biblioteca `signals`
  do SDK Android, que esta ponte embute, ganha no `<queries>` o intent `SENDTO` com `smsto`. Não é permissão nem
  `QUERY_ALL_PACKAGES`, mas o manifesto mesclado do seu app herda a visibilidade de todo app que atende esse intent (os apps de
  SMS e, às vezes, mensageiros), mesmo sem ligar o grupo de ameaça do aparelho. Confira a sua declaração de visibilidade de
  pacotes ao Google Play antes de atualizar. Quem já pede o grupo de ameaça do aparelho (`deviceThreat`) passa a receber o sinal
  `sms_app_untrusted` só por atualizar (peso 0, nenhuma regra padrão). Não provado em emulador nem em aparelho.
- w230 (dono, 22/12/2026, linha 21): `Sentomaru.Hybrid` e `Sentomaru.Hybrid.Maui` passam a `1.0.0-rc.4`, a versão do conjunto assinado; o `check-version` passa a exigir essa igualdade. Os dois nomes estão aprovados só para o feed privado (CodeArtifact, repositório `nuget`). Nada publicado.
- w221-5 (#833/#840, aditivo, nada publicado; `hybrid-bridge-v1` 1.1.0, só no MAUI): `SentomaruSdk` ganhou os nove métodos de `androidExtensions` (`TxIsEnrolledAsync`, `TxDiscardAsync`, `TxKeyCreateAsync`, `TxKeyCommitAsync`, `TxKeyAbortAsync`, `TxSignAsync`, `TxConfirmAndSignAsync`, `OfflineSealAsync`, `OfflineReconcileBodyAsync`), que o núcleo Android responde (assinatura de transação com tela de confirmação protegida e cadeia de prova offline), com os mesmos códigos fechados `Transaction:<CASO>` e `Offline:<CASO>`. `BridgeEnvelope` devolve `byte[]` também para `txKeyCreate` e `offlineReconcileBody` (`BytesReplies`). `OperationSummary.ToArgument()` e `TransactionSummaryArguments.Payment` montam o `summary`; resumo inválido é `Transaction:INVALID_SUMMARY` antes de sair do app. Geografia: `SentomaruLocationHeader` (`Encode`, `HeaderForAsync`, `MergeOptional`) e `LocationFix`/`LocationSource`, o cabeçalho `x-sentomaru-location` em `optional` do `sign`, sem permissão de localização nesta camada. A nota do `OperationSummary` que dizia "sem `confirmAndSign`" deixa de valer. Teste de host (`dotnet test`: contrato, envelope e transporte falso); nada em aparelho, HML ou produção. O Unity copia as fontes mas não declara nada sobre elas; KMP fora.
- w220-3a2 (aditivo, nada publicado): `CollectSignalsSnapshotAsync` ganhou `nativeHook` (`bool?`), o argumento novo do `hybrid-bridge-v1` que liga `native_hook_indicated` (catálogo 1.25.0, opt-in, só observa). O iOS coleta; o núcleo Android ignora. A assinatura do plano 44 continua para quem já compilou contra ela. Teste de host.
- #833/#840 (aditivo, nada publicado): `Sentomaru.Hybrid` ganhou o modelo do perfil de resumo sem valor (`operation-summary-v1`): `OperationSummary`, `PixKeyChangeSummary`, `OperationApprovalSummary` e `PixKeyType`, com validação, forma canônica, hash SHA-256 e o texto da chave na tela (`PixKeyTypes.Display`, `IsMasked`), lidos do vetor compartilhado. **Não há `confirmAndSign`**: o `hybrid-bridge-v1` não tem método de confirmação nem de assinatura v3, e a camada não assina nem desenha tela. Resumo inválido: `TxSummaryInvalid`. Teste de host, nada em aparelho. Offline e geografia seguem fora (precisam de método novo no contrato). Unity herda as fontes; KMP fora do escopo até haver cliente.
- #749 (dono, 15/12/2026): `Sentomaru.Hybrid` e `Sentomaru.Hybrid.Maui` passam a `1.0.0-rc.3`, alinhados aos outros SDKs antes da primeira publicação. Nada publicado.
- G14 (#754, aditivo, nada publicado): `SentomaruPins` e `SentomaruPinningRefusedException` (seção `network-pinning`, regras e caminhos de erro do Android) vieram do pacote Unity para `Sentomaru.Hybrid`; `Sentomaru.Hybrid.Maui` ganhou `SentomaruMauiPinning` (`CreateHandler`, `ValidationCallback`, `Decide`) e `SentomaruPinnedHttpHandler`. Sem dependência nova. Teste de host com handshake TLS real no `SocketsHttpHandler`; os handlers do MAUI e o aparelho sem prova.
- Plano 44 (marca de tela e lista de malware; o contrato `hybrid-bridge-v1` só saiu acima do `1.0.0-rc.1` na pré-release `1.0.0-rc.2` de 08/12/2026, da qual o .NET não faz parte): `MarkScreenAsync(screen, secure)`, `UnmarkScreenAsync(screen)` e `UpdateMalwareListAsync(json, publicKey)` (bytes, que viram Base64 no canal de texto). No Android, ligam a marca de tela do núcleo e a lista do `known_malware`. No iOS, o núcleo confere o id e não faz mais nada. Id inválido ou lista recusada é `ConfigurationError`. O adaptador nativo do MAUI fica fora deste repositório, e ligar a `Activity` às marcas cabe a ele. Nada em aparelho.
- Plano 44 (paridade dos detectores de ameaça): `CollectSignalsSnapshotAsync` ganhou `session`, `screen` e `deviceThreat` (`DeviceThreatSignals`, as listas do próprio app), repassados ao núcleo nativo; `null` = desligado. A assinatura anterior (`rasp`, `expectedSignerDigests`, `CancellationToken`) continua para quem já compilou contra ela. No Android ligam os detectores de sessão, tela e ameaça; no iOS, `call_active` e `screen_shared`, e `deviceThreat` é ignorado. Sem marca de tela nem `UpdateMalwareList` nesta camada. Consultivo, só evidência; nada em aparelho.

## 1.0.0-rc.1

Primeira candidata da numeração reiniciada em 22/11/2026 (nada foi publicado em registro público antes). Sem histórico anterior neste arquivo; o que a candidata prova e o que não prova está em `docs/sdk/matriz-sdk-aparelho.md`.

# Changelog

## Não lançado

- #749 (dono, 15/12/2026): `Sentomaru.Hybrid` e `Sentomaru.Hybrid.Maui` passam a `1.0.0-rc.3`, alinhados aos outros SDKs antes da primeira publicação. Nada publicado.
- G14 (#754, aditivo, nada publicado): `SentomaruPins` e `SentomaruPinningRefusedException` (seção `network-pinning`, regras e caminhos de erro do Android) vieram do pacote Unity para `Sentomaru.Hybrid`; `Sentomaru.Hybrid.Maui` ganhou `SentomaruMauiPinning` (`CreateHandler`, `ValidationCallback`, `Decide`) e `SentomaruPinnedHttpHandler`. Sem dependência nova. Teste de host com handshake TLS real no `SocketsHttpHandler`; os handlers do MAUI e o aparelho sem prova.
- Plano 44 (marca de tela e lista de malware; o contrato `hybrid-bridge-v1` só saiu acima do `1.0.0-rc.1` na pré-release `1.0.0-rc.2` de 08/12/2026, da qual o .NET não faz parte): `MarkScreenAsync(screen, secure)`, `UnmarkScreenAsync(screen)` e `UpdateMalwareListAsync(json, publicKey)` (bytes, que viram Base64 no canal de texto). No Android, ligam a marca de tela do núcleo e a lista do `known_malware`. No iOS, o núcleo confere o id e não faz mais nada. Id inválido ou lista recusada é `ConfigurationError`. O adaptador nativo do MAUI fica fora deste repositório, e ligar a `Activity` às marcas cabe a ele. Nada em aparelho.
- Plano 44 (paridade dos detectores de ameaça): `CollectSignalsSnapshotAsync` ganhou `session`, `screen` e `deviceThreat` (`DeviceThreatSignals`, as listas do próprio app), repassados ao núcleo nativo; `null` = desligado. A assinatura anterior (`rasp`, `expectedSignerDigests`, `CancellationToken`) continua para quem já compilou contra ela. No Android ligam os detectores de sessão, tela e ameaça; no iOS, `call_active` e `screen_shared`, e `deviceThreat` é ignorado. Sem marca de tela nem `UpdateMalwareList` nesta camada. Consultivo, só evidência; nada em aparelho.

## 1.0.0-rc.1

Primeira candidata da numeração reiniciada em 22/11/2026 (nada foi publicado em registro público antes). Sem histórico anterior neste arquivo; o que a candidata prova e o que não prova está em `docs/sdk/matriz-sdk-aparelho.md`.

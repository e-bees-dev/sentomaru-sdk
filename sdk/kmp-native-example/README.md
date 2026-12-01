# Exemplo mínimo: KMP com os SDKs nativos

Exemplo do guia [`docs/sdk/kmp-uso-nativo.md`](../../docs/sdk/kmp-uso-nativo.md) (fatia K0). **Não é um produto nem um artefato**: Gradle KMP isolado
(`shared` + `androidApp`) e fontes Swift do app iOS (`iosApp`, pacote SwiftPM sem `.xcodeproj`). As implementações chamam só `state()` e `sessionId()` do SDK nativo
(sem enroll, sem rede). Os comandos de compilação estão no §8 do guia.

O scope (`example` / `kmp-example` / `hml`) e o host `consumer.example` são **marcadores**: um app real usa os seus.

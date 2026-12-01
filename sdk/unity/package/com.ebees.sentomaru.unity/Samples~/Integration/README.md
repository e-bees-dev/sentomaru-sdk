# Exemplo de integração (Unity)

Mostra o caminho mínimo de um jogo: inicializar, ler o estado, inscrever a instalação quando precisa e enviar uma requisição assinada. Importe em *Package Manager > Sentomaru > Samples > Integration*, ponha `SentomaruIntegration` num GameObject de uma cena vazia e preencha os campos com os dados do **seu** app e do **seu** backend (os valores do exemplo são marcadores, não funcionam).

## Versões do Unity

Piso: **Unity 2022.3 LTS** (C# 9, `netstandard2.1`). Plataformas com ponte nativa: Android (minSdk 28, NDK r27c com Unity 6.3) e iOS 15+ (aparelho). No Editor, no desktop e no WebGL toda chamada falha com `ChannelError` e o exemplo avisa que a plataforma não é suportada, sem fingir sucesso.

## O que o exemplo faz

1. `SentomaruIntegrationFlow.PrepareAsync` (sem UnityEngine, testável fora do Editor): `initialize`, `state` e, se o estado for `NotEnrolled` ou `EnrollmentRequired`, pede um desafio ao **seu** backend e chama `enroll`.
2. `KeyInvalidated`: o fluxo para e sinaliza `NeedsAttention`. Resetar e inscrever de novo é decisão do jogo.
3. `SentomaruUnityWebRequest.SignAsync` assina uma requisição e anexa os cabeçalhos. O *evaluate* e o *bind session* da API Sentomaru são chamadas do seu servidor, com esses cabeçalhos; não são métodos da ponte.

## Classes de erro

| Classe | Códigos | O que fazer |
|---|---|---|
| `Retry` | `ChannelError`, `Cancelled` | tentar de novo mais tarde (a ponte não repete sozinha) |
| `Configuration` | `ConfigurationError`, `InvalidArgument`, `InvalidRequest:PARAMS`, `NotInitialized`, `AssetNotFound`, `NoActivity` | corrigir a configuração do app |
| `UnsupportedPlatform` | plataforma sem ponte | nada rodou; use um aparelho |
| `Refused` | qualquer outro código estável do SDK | registrar o código; não há mensagem a exibir |

O exemplo registra só nomes de etapas e códigos, nunca sinal, id de sessão, chave ou token.

## O que NÃO foi provado

- Este exemplo **compila** no Unity 6000.3.28f1 (importado como amostra, junto com os outros), mas **não foi executado** em Editor nem em aparelho. A lógica de `SentomaruIntegrationFlow` roda nos testes do repositório, fora do Unity, contra uma camada nativa falsa; o `MonoBehaviour` e a requisição assinada não foram executados.
- O enroll no iOS (App Attest), o `sign` contra um ambiente real e `KeyInvalidated` em aparelho não foram provados.
- Unity 2022.3 não foi provado em Android nem em iOS anterior ao 27; o pacote foi provado em aparelho só com o Unity 6000.3.28f1 (smoke, sem enroll).
- Sem pinning de TLS, sem escudo de tela, sem proteção do binário do jogo; os sinais são `client_observed` e evadíveis.

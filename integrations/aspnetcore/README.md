# Sentomaru.AspNetCore

> **Distribuição:** o pacote, até a 4.21.0 inclusive, está publicado no AWS CodeArtifact (domínio `sentomaru`, repositório `nuget`, conta `294953081604`, `us-east-1`). Login e URL do feed: [README da raiz, §4.2](../../README.md#42-configurar-o-feed-aws-codeartifact). O GitHub Packages não é mais usado.

Adapter oficial ASP.NET Core (.NET 10) para serviços consumidores (ex.: um serviço de pedidos) validarem integridade de requisições móveis via Sentomaru.

## 🚀 Capacidades

- **`ISentomaruClient` / `SentomaruClient`**: Cliente HTTP tipado com autenticação Bearer de workload e timeout estrito (default 2s). Nunca fabrica um "allow": indisponibilidade do Sentomaru volta como falha 503.
- **`SentomaruExtractor`**: Extração de `ForwardedMessageDto` a partir de `HttpRequest` (URI absoluta, corpo em Base64 até 64 KiB, inclusive sem `Content-Length`). Encaminha **somente** a allowlist `SentomaruExtractor.ForwardedHeaders`: componentes assinados do perfil (`content-type`, `content-digest`, `x-sentomaru-profile/org/app/environment/session/operation`), `Signature`, `Signature-Input`, `Content-Length` e `x-sentomaru-signals` (sinais observados pelo cliente, não assinados). `Authorization`, `Cookie` e qualquer outro cabeçalho do usuário nunca são enviados ao Sentomaru.
- **`[SentomaruIntegrity("operacao")]`**: Filtro de ação / endpoint que valida a prova criptográfica e as políticas de integridade do Sentomaru antes da execução da action.
- **`SentomaruClientOptions`**: Configuração centralizada para endereço base, `org/app/env`, token de workload, timeout e resiliência (fail-open vs fail-closed).

## 📦 Como Usar

### 1. Injeção de Dependência no `Program.cs`

```csharp
using Sentomaru.AspNetCore;

builder.Services.AddSentomaruClient(options =>
{
    options.BaseAddress = new Uri(builder.Configuration["Sentomaru:BaseAddress"]!); // https fora de Development
    options.WorkloadToken = builder.Configuration["Sentomaru:WorkloadToken"]; // do secret store, nunca do appsettings versionado
    options.Org = "ebees";
    options.App = "exampleapp";
    options.Env = "prod";
    options.Timeout = TimeSpan.FromSeconds(2);
    options.EnrollmentTimeout = TimeSpan.FromSeconds(10); // 4.8.0: só a inscrição (verifica a atestação); padrão 10 s
});
```

`Timeout` vale para avaliação, desafio, renovação e as demais chamadas. A inscrição verifica a atestação (cadeia Android
ou App Attest: ~1,1 s só de verificação no servidor de testes, e um consumidor real viu passar dos 2 s) e espera o maior entre
`Timeout` e `EnrollmentTimeout` (4.8.0), nunca menos que `Timeout`. `Timeout` zero, negativo ou infinito deixa o prazo
do `HttpClient` também para a inscrição. Os dois têm teto de 5 min, conferido na partida. Prazo estourado é 503
`sentomaru-unavailable` para o app, e uma recusa da inscrição sai no log com o `AttestationReason` (4.8.0).

### Semântica de segurança (fail closed)

| Situação | Resultado |
|---|---|
| Sem `Signature-Input` **ou** sem `Signature` (ou vazios) | 401 `proof-required` (sempre; `FailOpen` não muda isso). Cabeçalhos presentes não significam prova válida: a validade só o Sentomaru decide |
| `ISentomaruClient` não registrado | 503 `integrity-unavailable` |
| Corpo > 64 KiB | 413 `body-limit` |
| Cabeçalhos de assinatura presentes (não verificados), Sentomaru fora (timeout/503) | 503; só em `Development` com `FailOpen: true` a action roda — nesse caso uma prova forjada passa durante a queda |
| Veredito `allow`/`shadow` | action roda; `deny`/`challenge`/desconhecido → 403/401 (4.5.0: `challenge` `step_up` roda só se o `ISentomaruChallengeHandler` do consumidor devolver `Proceed`; 4.6.0: `reattest` em `ZeroTrust` é sempre 401) |
| Fora de `Development`: `FailOpen: true`, `BaseAddress`/`PublicBaseUrl` http, nem `PublicBaseUrl` nem `KnownProxies`, ou `Enabled: false` sem `DisabledAcknowledged: true` | o host **não sobe** (`OptionsValidationException` em `ValidateOnStart`) |
| `Enabled: false` + `DisabledAcknowledged: true` fora de `Development` | chave de desligamento deliberada e auditável: log Error na partida e em cada requisição protegida liberada sem verificação |

`@target-uri`: `[SentomaruIntegrity(PublicBaseUrlOverride=...)]`, senão `Sentomaru:PublicBaseUrl`, senão a própria requisição; `X-Forwarded-Proto`/`X-Forwarded-Host` só valem quando o par direto está em `Sentomaru:KnownProxies`.

`DeviceAssuranceLevel.Observe` (antigo `DeviceTrustLevel.Observe`/`RuntimeTrust`) é **só telemetria e não oferece proteção**: a action sempre roda; se houver prova ela é avaliada e o veredito vai para o log. Nunca é padrão (`ZeroTrust` é); declare-o explicitamente só em operações conscientemente desprotegidas. `Enabled: false` desliga a verificação: em `Development` com aviso; fora dele só com `DisabledAcknowledged: true` (log Error), caso contrário o host não sobe e, se a validação for contornada, o filtro responde 503.

## Alerta do disjuntor (`OnOpened`, Plano 46 / W-B15, #607)

`SentomaruCircuitBreakerOptions.OnOpened` é chamado quando o disjuntor abre, com o instante da abertura. **O SDK não envia alerta a ITSM nenhum:** o destino é do host. Ligue o callback ao alerta que o host já usa, por exemplo uma métrica que o seu alertador lê. Mantenha o callback rápido e sem exceção: ele roda dentro da chamada que abriu o disjuntor. Sem callback, o disjuntor funciona igual e só não avisa.

```csharp
var opened = new Meter("Meu.Host").CreateCounter<long>("sentomaru_breaker_opened");
builder.Services.AddSentomaruWebSites(o =>
{
    o.CircuitBreaker.Enabled = true;
    o.CircuitBreaker.OnOpened = _ => opened.Add(1);
});
```

## Próxima versão (número na montagem do lote): verificador do recibo de presença fora do servidor (Plano 46 / W-B03, #636; só acréscimos)

O recibo de presença (`WebPresenceReceiptDto`, schema `sentomaru-web-presence-receipt/2`) passa a ser conferido no backend do consumidor, só com a chave pública publicada do Trust:

```csharp
// PEM de /.well-known/sentomaru-trust-keys/keys/{receipt.KeyId}.pub, buscado uma vez e fixado (pinned) na configuração
bool ok = SentomaruWebPresence.VerifyReceipt(receipt, publishedPem)
    && SentomaruWebPresence.ReceiptMatches(receipt, "acme/web/prd", subjectRef, "document_sign", operationId, digest)
    && DateTimeOffset.FromUnixTimeSeconds(receipt.VerifiedAt) > DateTimeOffset.UtcNow.AddMinutes(-5);   // janela sua
```

- `VerifyReceipt(receipt, string pem)`, `VerifyReceipt(receipt, ReadOnlySpan<byte> spki)` e `VerifyReceipt(receipt, Func<string, string?> publishedPem)` (catálogo por nome: só a chave do `keyId` do próprio recibo conta). ECDSA P-256 SHA-256, assinatura IEEE P1363; qualquer outra coisa é `false`, nunca exceção.
- `ReceiptMessage(receipt)`: os bytes assinados (doze linhas separadas por LF), null quando um membro sai do formato.
- O verificador não lê o relógio nem sabe qual operação você esperava: a janela de `VerifiedAt` e `ReceiptMatches` são do consumidor.
- Vetores compartilhados com o verificador do servidor: `contracts/web/web-presence-receipt-vectors-v1.json` (`WebPresenceReceiptVectorsTests`).

## 4.45.0: motivo na observação e tipo na falha (só acréscimos, ExampleBackend#1837)
- **`SentomaruObservation.AttestationReason`** (`init`, fora dos membros posicionais, então a desconstrução da 4.44.0 compila): o `attestationReason` de uma recusa que o Sentomaru respondeu na avaliação (por exemplo 422 `hardware-not-proven` com `app_id_mismatch`). Nulo em veredito (2xx) e em recusa sem motivo. Uma rota `[SentomaruIntegrity]` pode repassá-lo em `SentomaruApiError.AttestationReason`.
- **`SentomaruClientResult<T>.ChallengeKind`** (`init`): na falha 401 `challenge-required` que o próprio Sentomaru respondeu, o tipo bruto de `SentomaruApiError.ChallengeKind` (token de 1 a 32 caracteres, conhecido ou não pelo adaptador). Nulo em qualquer outra falha, em corpo sem tipo e em sucesso.
- **Por qual caminho chega o `app_update`:** pelo veredito 2xx `challenge` (a regra `appBuild` produz `challenge` na avaliação), lido em `EvaluationResponseDto.ChallengeKind` e devolvido ao app pelo filtro como 401 do próprio adaptador (4.44.0). O servidor Sentomaru não responde 401 `challenge-required` hoje (o 401 é do adaptador); `Failure.ChallengeKind` cobre o caso de ele responder, sem perder o tipo.
- **Prova:** `ObservationReasonAndFailureKindTests`.

## 4.44.2: o tempo decorrido também decide o `timeout` (correção)

A 4.44.1 olhava só o cancelamento do prazo do avaliador. Quando o prazo do cliente disparava primeiro, o do avaliador podia
faltar alguns milissegundos e a avaliação ainda voltava como `http_error`. Agora o tempo medido desde antes de armar o prazo
também conta: passou do prazo, é `timeout`. Nada mais muda.

## 4.44.1: prazo da política web vencido conta como `timeout` (correção)

O avaliador da política web e o cliente armam o mesmo prazo por chamada. Com o pool de threads disputado, o do cliente podia
disparar primeiro e a avaliação voltava como `http_error` (503). Agora, se o prazo do avaliador já passou, o resultado é
`timeout`, com o mesmo `FailClosedTriggered` de antes. Nada mais muda.

## 4.44.0: `challengeKind: "app_update"` (só acréscimo)
Quando o veredito é `challenge`, sem tipo próprio, e os motivos trazem `APP_BUILD_OUTDATED` (regra `appBuild` da política), a resposta continua 401 `challenge-required` e passa a levar `challengeKind: "app_update"`. SDK anterior trata como desafio genérico. No `deny` nada muda: o código já é o primeiro motivo.

## 4.43.0: prazo próprio das chamadas do guarda de sessão web (só acréscimos)

ExampleBackend#1837 (w191). O cliente de cada site usa `PolicyTimeoutMilliseconds` como prazo de toda chamada, então a conferência da prova de sessão
(`SentomaruWebSessionGuard.VerifyProofAsync`) era cortada no prazo da política mesmo quando o token de quem chamou aceitava esperar mais.

- **`SentomaruWebSitesOptions.SessionGuardTimeoutMilliseconds`** (`int?`, padrão `null`; 100 a 30000): prazo das quatro chamadas do guarda
  (`web/session-keys` POST e DELETE, `web/session-nonces`, `web/session-proofs`), por chamada (um `CancellationTokenSource` ligado ao token de
  quem chamou). O `HttpClient.Timeout` do cliente do site passa a cobrir o maior prazo mais 1 s, então nunca corta antes.
- As chamadas da política web (`web/evaluations`) continuam em `PolicyTimeoutMilliseconds`; o token de quem chamou continua cancelando antes.
- O estouro do prazo dá o mesmo resultado e a mesma métrica de antes (`ExceptionType` `TimeoutException`, `proof_error` no
  `OnWebSessionProof`). `null` mantém exatamente o comportamento da 4.42.0. O ExampleBackend usa política 1000 ms e prova 1500 ms.
- **Prova:** `WebSessionGuardTimeoutTests` (null corta em 1000; 1500 deixa passar uma prova de 1200 ms e corta em 1500; a política segue
  cortando em 1000; nonce também; o token de quem chamou cancela antes).

## 4.42.0: ASN da borda na avaliação web (só acréscimos)

Plano 46 / W-B12 (w191). Contrato `contracts/web/web-evaluation-v2.md`, adendo `asn`.

- **`SentomaruEdgeWebSignalOptions.SendAsn`** (padrão `false`): com a borda confiável (o mesmo `X-Sentomaru-Edge-Auth` e provedor de `AddSentomaruEdgeWebSignals`), `EvaluateWithEdgeSignalsAsync` manda o `X-Sentomaru-Edge-ASN` como membro `asn` da avaliação (1 a 4294967295; `AS` na frente é aceito; ausente, repetido ou fora do formato não vai). A lista `DatacenterAsns` não entra nisso: o servidor compara com a lista dele.
- Só vai para site com `AcceptEnforce` (contrato v2). O cliente (`EvaluateWebAsync`) tira o membro de toda chamada v1 e de valor fora do intervalo. Ligue só para escopo cujo servidor tem `SENTOMARU_WEB_ASN_MATCH` ligada, fora de produção; outro servidor recusa o corpo inteiro (400 `web-evaluation-format`) e a avaliação cai no fail-open.
- A resposta traz `AsnDatacenter` (`Declared`, `ServerMatched`, `ListVersion`): `ServerMatched` é o ASN declarado encontrado na lista do servidor, **nunca verificação** da rede do visitante; só observe, não muda a recomendação.
- `ISentomaruWebPolicyEvaluator.EvaluateAsync(origin, operation, signals, asn, ct)`: sobrecarga nova com implementação padrão que ignora o ASN (implementações próprias continuam compilando). `SentomaruEdgeSignals.ReadAsn(headers, options)` lê o valor.
- **Prova:** `WebEvaluationAsnAdapterTests`, sobre os casos neutros `webEvaluationAsn` de `contracts/sdk/web-anti-ato-vectors-v1.json` (os mesmos do porte Node), e o corpo montado lido pelo parser do servidor.

## 4.41.0: desafio, registro e supressão do DBSC (só acréscimos)

Plano 46 / W-B04 (#603, #631). Contrato `contracts/web/web-dbsc-v1.md`. Até a 4.40.0 o adaptador só tinha a renovação; o consumidor que quisesse registrar uma sessão DBSC chamava as outras rotas por HTTP cru.

- **`IssueWebDbscChallengeAsync(sessionRef)`**: `POST web/dbsc/challenges`. Devolve `WebDbscChallengeResponseDto` (`Challenge`, `ExpiresAt`; uso único, 5 minutos, no máximo 4 pendentes por sessão). O consumidor põe o desafio no `Secure-Session-Registration` (login) ou no `Secure-Session-Challenge` (renovação sem prova).
- **`RegisterWebDbscSessionAsync(WebDbscRegistrationRequestDto)`**: `POST web/dbsc/registrations`, com `SessionRef`, `Jwt` (o JWT de registro que o navegador mandou, com a chave pública) e `Audience` (a URL em que o backend o recebeu). O estado volta `registered`, `same` ou `refused`, com `Reason` fechado.
- **`DeleteWebDbscSessionAsync(sessionRef)`**: `DELETE web/dbsc/sessions/{sessionRef}` (logout ou supressão). `true` quando apagou; `404 web-session-key-unknown` quando não havia sessão.
- Uma resposta fora do contrato vira `502 invalid-response`. Com `SENTOMARU_WEB_DBSC_ENABLED` desligada, as três respondem `404 web-dbsc-off`. A implementação padrão da interface responde `501 not-implemented`.
- **Prova:** `WebDbscTests.The_adapter_runs_challenge_registration_refresh_and_delete_against_the_real_routes` roda o adaptador contra as rotas reais, com tokens assinados no teste. O teste faz desafio, registro, renovação `verified`, a mesma renovação de novo (`unknown-challenge`, com `WEB_DBSC_BINDING_DOWNGRADE` `DETECTED`) e a supressão. `WebSessionAdapterTests` confere os corpos contra os leitores estritos do servidor. A prova em navegador real ainda não foi feita.

## 4.40.0: ExampleBackend#1837, segunda rodada (só acréscimos)

Os três pedidos da conferência do ExampleBackend com a 4.39.0. Os padrões mantêm o comportamento da 4.39.0.

1. **Janela própria da prova de sessão.** `SessionProofMaxPerMinutePerSite`:
   - `null` (padrão): a prova usa o `MaxPerMinutePerSite`, como na 4.39.0.
   - `0`: desliga a janela por minuto da prova. Fica só o `MaxConcurrentPerSite`, se configurado.
   - Valor positivo: janela própria da prova.

   O valor é lido quando o limitador do site é criado. A política e o login continuam no `MaxPerMinutePerSite`.
2. **Exceção distinguível.**
   - `WebSessionGuardOutcome.ExceptionType` traz o nome do tipo da exceção (por exemplo `HttpRequestException`), sem mensagem nem pilha. Vale em registro, remoção, nonce e prova, e é `null` quando houve resposta.
   - Com `SessionGuardExceptionOutcome = true`, o `Outcome` dessas chamadas passa a `exception`. Sem a opção, fica o da 4.39.0: `store-unavailable` ou `internal-error`, quando o cliente HTTP capturou a exceção, e `error`, quando ela escapou na guarda.
   - Uma resposta sem corpo ou com corpo ilegível **não** é exceção.
   - O mesmo nome sai em `SentomaruClientResult.ExceptionType` para as rotas de sessão web.
   - Assim o host pode gravar o aviso no nível dele (por exemplo `LogWarning` só com o tipo), e o SDK continua em `LogDebug`.
3. **`keyOrigin` no registro da chave.** O servidor **exige** o campo: `POST …/web/session-keys` sem `keyOrigin` é recusado com 400 (`WebSessionRouteInput.ParseKey`). Ausência e `"webcrypto"` **não** são tratadas do mesmo jeito. O `RegisterKeyAsync` manda `"webcrypto"` por padrão, que é o valor certo para a chave do `@ebees/sentomaru-web`, e a passkey manda `"passkey"`. Nada muda no SDK; um teste fixa os dois lados.

**Compatibilidade.** Só acréscimos: duas propriedades de opção, uma propriedade `init` no `WebSessionGuardOutcome` e outra no `SentomaruClientResult`. Os padrões repetem a 4.39.0.

## 4.39.0: ExampleBackend#1837 (acréscimos; ajustes de privacidade do cliente HTTP ligados)

### ExampleBackend#1837

O que faltava para o ExampleBackend trocar o código próprio de prova de sessão, de fraude de login e PIX web e de passkey pelo do SDK sem mudar o
comportamento em produção. Tudo é opcional e o padrão é o comportamento da 4.38.0, menos os ajustes de privacidade do cliente HTTP (item 4),
que vêm ligados.

1. **Prova de sessão (`ISentomaruWebSessionGuard`).**
   - `SessionProofPolicySignals` escolhe o que vai à política web:
     - `All` (padrão): todos os sinais, como antes;
     - `Contract`: só `WEB_SESSION_KEY_MISSING`, `WEB_COOKIE_REPLAY_NO_PROOF` e `WEB_SESSION_KEY_NEW_FOR_ACCOUNT`, e só em `DETECTED`,
       `NOT_DETECTED` ou `UNKNOWN`;
     - `None`: nada; o host lê `WebSessionGuardOutcome.Signals` e decide.
   - `WebSessionGuardOutcome.Signals` traz sempre o que a checagem devolveu, sem filtro.
   - Com `All`, um único estado fora do catálogo faz o avaliador de política pular a avaliação inteira, porque o servidor recusaria o corpo.
     Já era assim; `Contract` evita.
   - `MaxConcurrentPerSite` (0 = desligado, o padrão) limita as chamadas em voo por site, ao lado de `MaxPerMinutePerSite`. A chamada acima
     do limite é descartada (`dropped`), nunca enfileirada.
2. **Fraude de login e PIX web (`ISentomaruWebLoginFraudReporter`).**
   - `ReportLoginAsync(SentomaruWebLoginReport)` e `ObserveLogin(SentomaruWebLoginReport)` aceitam `IpAddress` e `ClientUserAgent`, que
     passam pela mesma validação de `SentomaruFraud.WithSessionSignals`:
     - endereço que não é IPv4 ou IPv6 literal sai fora;
     - user agent com caractere de controle sai fora;
     - user agent acima de 512 caracteres é cortado no limite.

     A avaliação nunca se perde num 400 por isso. Sem os dois campos, o corpo é idêntico ao da forma posicional (teste).
   - `LoginFraudTimeoutMilliseconds` (0 = desligado, o padrão) dá prazo próprio a cada relato, também ao `ObserveLogin`, que roda sem token
     do chamador. Passado o prazo, o resultado é `timeout`.
   - `FraudOperationGates` por site: uma operação listada (por exemplo `"pix_payment": true`) liga ou desliga pelo próprio valor, seja qual
     for o `LoginFraudEnabled`. A não listada segue o `LoginFraudEnabled`, como antes.
   - `MaxConcurrentPerSite` vale também aqui, com limitador próprio.
3. **Passkey (`ISentomaruPasskeyWitness`).** `RemoveCredentialEverywhereAsync(credentialRef, rpId)` remove a credencial quando não há origem.
   - Alcança todos os sites com `PasskeyEnabled` cujo rpId confere: o `RpId` configurado no site ou, sem ele, o host de uma das origens
     ou um sufixo registrável dele. Com `rpId` nulo, alcança todos os sites com `PasskeyEnabled`.
   - Faz uma chamada por escopo do Sentomaru.
   - O resultado é `removed`, `partial`, o primeiro código de erro ou `disabled` (nenhum site).
4. **Privacidade do cliente `Sentomaru.AspNetCore.WebSites` (ligado por padrão).**
   - O log padrão do `IHttpClientFactory` sai desse cliente. Ele gravava o endereço, e em `DELETE web/session-keys/{sessionRef}` o endereço
     leva a referência da sessão.
   - Redirecionamento não é seguido (`AllowAutoRedirect = false`): a credencial de workload não vai a outro endereço.
   - A resposta é limitada por `MaxResponseBytes` (1 MiB por padrão, de 4 KiB a 16 MiB); acima disso a chamada falha e cada componente
     segue aberto (fail-open).

**Compatibilidade.**
- Só acréscimos na API pública: membros novos de interface têm implementação padrão, e os membros novos dos registros são propriedades
  `init`.
- Quem implementa `ISentomaruWebLoginFraudReporter` por conta própria recebe a forma nova encaminhada à antiga, sem `IpAddress` e
  `ClientUserAgent`. Quem implementa `ISentomaruPasskeyWitness` recebe `501 not-implemented` na remoção por rpId. Quem implementa
  `ISentomaruSiteRouter` recebe lista vazia em `ResolveAll`.
- O que muda sem opção é o item 4:
  - quem dependia do log do `IHttpClientFactory` para esse nome pode religá-lo com
    `services.AddHttpClient("Sentomaru.AspNetCore.WebSites").AddDefaultLogger()`, sabendo que ele grava a referência da sessão;
  - quem troca o handler primário desse nome precisa manter `AllowAutoRedirect = false`.

## 4.38.0: repasse do Web Bot Auth e guardrail de LLM/MCP com chamador real (acréscimos e mudanças de comportamento)

Duas entradas nesta versão: `SentomaruWeb.WithBotAuth` (W-B16, #609, opt-in) e o middleware do guardrail de LLM/MCP (`AddSentomaruLlmGuardrails`, `UseSentomaruLlmGuardrails`, `WithSentomaruLlmGuardrails`; achado 15).

### Repasse do Web Bot Auth (RFC 9421) na avaliação web (só acréscimo, opt-in)

Plano 46 / W-B16 (#609). `SentomaruWeb.WithBotAuth(request, agentRequest)` põe em `WebEvaluationRequestDto.BotAuth` o `Host` (em minúsculas) e os cabeçalhos `Signature-Agent`, `Signature-Input` e `Signature` da requisição do agente, para o **servidor** conferir a assinatura. Cabeçalho ausente, repetido ou fora do formato e tamanho que o servidor aceita: o pedido volta igual, sem `botAuth`. `Signature-Input` vai até 512 caracteres (#634: a assinatura do rascunho com `nonce` de 64 bytes passa de 256), `Signature-Agent` até 256 e `Signature` até 600. Sem chamar o método nada muda (o membro sai omitido).

- **Só em laboratório ou HML, com o interruptor do servidor ligado.** O servidor só aceita `botAuth` com `SENTOMARU_WEB_BOT_AUTH=true` e diretório de chaves configurado, e **nunca** em escopo de produção. Fora disso ele recusa o corpo inteiro (`400 web-evaluation-format`) e a avaliação se perde: chame o método só para esses escopos.
- **Agente verificado é agente, nunca humano.** O resultado volta como `WEB_BOT_AUTH_VERIFIED` (`DETECTED` ou `NOT_DETECTED`), só observe; a resposta continua consultiva.
- O adaptador não verifica assinatura nem guarda nada do agente.

### Guardrail de LLM/MCP com chamador real

Plano 46, achado 15 / W-B16. O `SentomaruLlmGuardrailEngine` (4.32.0) não tinha chamador. Agora tem registro, middleware e marca por rota:

```csharp
builder.Services.AddSentomaruLlmGuardrails(builder.Configuration.GetSection("Sentomaru:LlmGuardrails"));
var app = builder.Build();
app.UseSentomaruLlmGuardrails();                      // antes dos endpoints; o roteamento do WebApplication já vem antes
app.MapPost("/copiloto", (PedidoDto p) => ...).WithSentomaruLlmGuardrails();
app.MapPost("/mcp", ...).WithSentomaruLlmGuardrails(SentomaruLlmGuardrailKind.McpToolCall);
```

- **Antes do model binding:** o middleware lê o corpo (JSON em qualquer profundidade, ou `text/plain`), marca e mascara. Com
  `RewriteBody` (padrão), o handler recebe o corpo **já mascarado**: o dado pessoal não chega ao código que chama o LLM. O resultado
  fica em `HttpContext.Items[SentomaruLlmGuardrailMiddleware.ResultItem]`.
- **`Enforce = false` (padrão): observa.** Mascara e marca, nunca bloqueia. Com `Enforce = true` recusa:
  - 422 `llm-guardrail-blocked` em injeção suspeita, em ferramenta MCP fora de `AllowedMcpTools`, em JSON inválido ou fundo demais;
  - 413 `llm-guardrail-body-limit` acima de `MaxBodyBytes` (64 KiB por padrão, no máximo 1 MiB);
  - 415 `llm-guardrail-content-type` em tipo de conteúdo que não é JSON nem texto.

  A recusa leva só os códigos, nunca o texto. O log também leva só os códigos.
- **MCP:** em JSON-RPC `tools/call`, confere o nome contra a lista e percorre os `arguments` inteiros (objetos, listas, números),
  devolvendo ao handler o pedido com os argumentos mascarados. Os outros métodos passam sem mudança.
- **Novos na API:** `InspectJson(JsonElement)`, `EvaluateMcpToolCall(string, JsonElement, …)` (a forma com `Dictionary<string,string>`
  continua) e `LooksLikeInjection`. Padrões de injeção em português do Brasil, além dos de inglês.
- **Mascaramento conservador, como antes:** todo número no formato de CPF ou de CNPJ é mascarado, porque um documento real digitado
  errado continua sendo dado pessoal. O dígito verificador só classifica o achado: `pii_cpf_redacted` (válido) ou
  `pii_cpf_shape_redacted` (só o formato), e o mesmo para CNPJ. CPF, CNPJ e cartão enviados como número JSON também são mascarados.
  O formato pega também outros números de 11 ou 14 dígitos (um celular sem pontuação, por exemplo): é o custo do lado conservador.

**Limites, sem rodeio:** é lista de padrões, não modelo nem detector. Não pega injeção reescrita, indireta (num documento ou página
que o LLM lê), codificada, partida em campos ou em outro idioma. Só mascara CPF, CNPJ, e-mail e cartão; nome, endereço, telefone e
dado pessoal em texto livre passam. Resultado limpo quer dizer "nenhum padrão da lista", nunca "seguro". Não é sinal do Sentomaru e
não entra no Nível de Garantia.

**Casos compartilhados (W-B17):** o comportamento do motor está em `contracts/sdk/llm-guardrail-vectors-v1.json` (entradas, veredito,
achados e texto mascarado, gerados executando este motor). `SentomaruLlmGuardrailTests` lê o arquivo, e os portes Node
(`integrations/node`) e Python (`integrations/python`) leem o mesmo; mudar o motor sem regenerar os casos falha os três.

### Presença transacional web (Plano 46 / W-B03, #626; só acréscimos)

O adaptador só repassa; quem verifica a cerimônia WebAuthn e assina o recibo é o servidor. As rotas do servidor estão atrás de uma flag desligada (`404 web-presence-off`).

```csharp
var regChallenge = await client.CreatePresenceRegistrationChallengeAsync(subjectRef, ct);       // POST …/web/presence-credentials/challenges
// a página roda createPresenceCredential (@ebees/sentomaru-web/presence) e devolve rpId, credentialId, clientDataJson, attestationObject
var registered = await client.RegisterPresenceCredentialAsync(new WebPresenceRegistrationRequestDto
{ SubjectRef = subjectRef, RpId = "shop.example.test", Origins = ["https://shop.example.test"], /* membros da página */ }, ct);   // 422: AttestationReason = slug

var digest = SentomaruWebPresence.PayloadDigest(bytesQueSeraoExecutados);
var challenge = await client.CreatePresenceChallengeAsync(subjectRef, "document_sign", operationId, digest, ct);
// a página roda getPresenceAssertion com binding e devolve credentialId, clientDataJson, authenticatorData, signature
var presence = SentomaruWebPresence.TryBuildAssertion(subjectRef, operationId, digest, challenge.Value!.Nonce, credentialId, ["https://shop.example.test"],
    clientDataJson, authenticatorData, signature);                                               // null: a rota recusaria; nada é enviado
var result = await client.EvaluateWebAsync(SentomaruWeb.TryBuild("document_sign", signals)!.WithPresence(presence!), ct);
// result.Value.Presence: State (verified, missing, refused, unknown), Outcome, UserVerified e Receipt (schema sentomaru-web-presence-receipt/2)
```

- Métodos novos em `ISentomaruClient` com padrão `501 not-implemented`: `CreatePresenceRegistrationChallengeAsync`, `RegisterPresenceCredentialAsync`, `GetPresenceCredentialStatusAsync`, `RevokePresenceCredentialsAsync`, `CreatePresenceChallengeAsync`.
- `WebEvaluationRequestDto.Presence` (omitido quando nulo): a chamada com presença vai como contrato v2 (`Sentomaru-Web-Contract: 2`), o único que leva o membro, e pode receber a resposta de step-up imposta. `WebEvaluationResponseDto.Presence` traz o recibo.
- O recibo (`WebPresenceReceiptDto`) é assinado pela chave de recibo do Trust (`keyId`, chave pública em `/.well-known/sentomaru-trust-keys/keys/{keyId}.pub`); o servidor já o conferiu com essa chave antes de entregar. Desde o #636 o pacote o verifica offline (`SentomaruWebPresence.VerifyReceipt`, seção acima); a mensagem assinada está em `contracts/web/web-presence-v1.md` seção 6.1.
- Corpo fora do formato das rotas (referências, resumo, nonce, base64url, origens `https://host[:porta]` distintas, 1 a 4): `400 web-presence-format` sem envio. Resposta fora do contrato: `502 invalid-response`.
- Testes: `WebPresenceAdapterTests` (contra as rotas reais em processo, com o registro e a asserção feitos pelo SDK web sobre autenticador em software). Navegador e autenticador reais não rodaram.

### Limite de contexto, senha vazada e `FailClosed` (muda comportamento; Sentomaru#622, #623)

- `[SentomaruRateLimit]` e `RequireSentomaruRateLimit` precisam de `services.AddSentomaruContextRateLimiter(...)` (ou de um `ISentomaruContextRateLimiter` seu). Sem registro a requisição **falha** (500); antes ela passava sem limite. O modo padrão só observa.
- Chamador sem `sub` e sem `sid` (um `/login`) é contado pelo endereço de origem (`Connection.RemoteIpAddress`; IPv6 por /64), não num balde único. Atrás de proxy, configure o `ForwardedHeaders` do ASP.NET, senão todos têm o endereço do proxy.
- `AddSentomaruLeakedPasswordChecker` cria um cliente da `IHttpClientFactory` por consulta, relê as opções (`IOptionsMonitor`), completa a barra final de `RangeEndpointBase`, envia `User-Agent` e guarda a resposta de cada prefixo de 5 caracteres em memória (`CacheTtl`, padrão 5 min, no máximo 256 prefixos; zero desliga). Nem a senha nem o hash dela são guardados.
- `VerifyProofAsync` numa operação `FailClosed` também pede step-up quando a consulta é descartada ou falha.
- Numa operação `FailClosed`, os resultados `dropped` e `not_built` da política web agora pedem step-up (`RequiresStepUp`).

## 4.37.0: prova da borda nos cabeçalhos `X-Sentomaru-Edge-*` (muda o comportamento de quem ligou `TrustEdgeHeaders`)

Plano 46 / W-B14 (#608/#609). Duas mudanças na leitura dos cabeçalhos dos conectores de `integrations/edge/*`:

- **Caminho do Fraud (`FraudEvaluationRequestDto.WithEdgeSignals`, `SentomaruEdgeSignalsOptions`): o interruptor sozinho não é mais confiança.** Além de `TrustEdgeHeaders = true` e do provedor em `TrustedProviders`, o pedido precisa trazer **exatamente um** `X-Sentomaru-Edge-Auth` igual (comparação em tempo fixo) a `SharedSecret`, o mesmo segredo configurado no conector da borda (16 a 512 caracteres ASCII visíveis, sem espaço). Com o interruptor ligado e sem segredo válido **nada é lido** (fecha). Na 4.35.0 bastava o interruptor: quem alcançasse a origem sem passar pela borda forjava os cabeçalhos. `SentomaruEdgeSignalsOptions.Validate()` devolve os erros de configuração para quem liga a seção `Sentomaru:EdgeSignals` e quer recusar a partida. Guarde o segredo em cofre, nunca em arquivo.
- **Nomes dos provedores:** os que os conectores carimbam, `cloudflare`, `aws-cloudfront`, `fastly-compute`, `envoy` e `nginx`. A documentação da 4.35.0 dizia `cloudfront` e `fastly`, que nunca casavam com o carimbo; continuam aceitos como apelidos.
- **Caminho da avaliação web (novo, `SentomaruEdgeWebSignalOptions`, `AddSentomaruEdgeWebSignals`, `EvaluateWithEdgeSignalsAsync`):** a mesma prova por segredo; declara só os sinais observe-only `WEB_ASN_DATACENTER_OR_TOR`, `WEB_JA4_AUTOMATION` e `WEB_AUTOMATION_HINT`, e a declaração do próprio consumidor prevalece. Vetores compartilhados: `contracts/web/edge-signals-vectors-v1.json`.

**Atualizando de 4.35.0:** quem tinha `TrustEdgeHeaders = true` passa a não ler nada até configurar `SharedSecret` no adaptador e o mesmo valor no conector (`SENTOMARU_EDGE_SECRET`; ver `integrations/edge/README.md`). O porte Node (`edgeWebSignals`, opção `sharedSecret`) segue o mesmo comportamento.

## 4.36.0: renovação DBSC e seus dois sinais (só acréscimos)

Plano 46 / W-B04 (#603), contrato `contracts/web/web-dbsc-v1.md` (seção «Sinais») e contrato de Fraud v1.3.

- **`ISentomaruClient.RefreshWebDbscSessionAsync(WebDbscRefreshRequestDto)`**: `POST web/dbsc/refreshes` com a credencial de workload do escopo. O backend repassa o JWT de renovação que o navegador mandou (`SessionRef`, `Jwt`, `Audience`) e, se quiser, `NetworkChanged`: só o booleano da própria comparação do endereço ou ASN desta requisição com o da sessão, **nunca o endereço**. Sem ele, o sinal de sequestro volta `UNKNOWN`. Implementação padrão da interface: `501 not-implemented`. A resposta (`WebDbscRefreshResponseDto`) é consultiva: `state` (`verified` ou `refused`), `reason` e `signals`.
- **`signals`** vem vazio enquanto o servidor não ligar `SENTOMARU_WEB_DBSC_SIGNALS_ENABLED` (desligada por padrão). Com `SENTOMARU_WEB_DBSC_ENABLED` desligada (o padrão), a rota responde `404 web-dbsc-off` antes de tudo.
- **`FraudEvaluationRequestDto.WithDbscRefresh(resposta)`** copia os dois sinais para os membros novos `webSignals.dbscBindingDowngrade` e `webSignals.dbscSessionHijack` (Fraud v1.3): `DETECTED` vira `true`, `NOT_DETECTED` vira `false`, `UNKNOWN` ou ausente fica de fora (nunca `false`). Uma resposta sem sinais devolve o pedido sem mudança. `WithWebSignals` ganhou os dois parâmetros opcionais.
- **`SentomaruWebSession.DbscSignals(resposta)`** devolve os pares para `SentomaruWeb.TryBuild` (avaliação web).
- **Só observação:** `WEB_DBSC_BINDING_DOWNGRADE` e `WEB_DBSC_SESSION_HIJACK` têm peso `0` no Fraud e não entram em regra imposta da política web (o canal web nunca nega). Um servidor anterior à v1.3 ignora os dois membros de `webSignals`; um servidor sem a rota responde 404.
**Registro por DI (sem pacote novo, mesma 4.36.0).** O cliente DBSC é o próprio `ISentomaruClient`: nada além de `AddSentomaruClient`. Num backend .NET que atende um front Angular, a rota de renovação do consumidor recebe o JWT do navegador e repassa:

```csharp
// Program.cs: o escopo web (organização, app, ambiente e credencial de workload do site)
builder.Services.AddSentomaruClient("web", o => builder.Configuration.GetSection("Sentomaru:Sites:web").Bind(o));

// a rota de renovação DBSC do consumidor (refresh_url das instruções de sessão)
app.MapPost("/auth/dbsc/refresh", async ([FromKeyedServices("web")] ISentomaruClient sentomaru, HttpContext http, CancellationToken ct) =>
{
    var jwt = http.Request.Headers["Secure-Session-Response"].ToString();   // o nome do cabeçalho é do navegador; confira na versão em uso
    var sessionRef = /* a referência opaca da sessão, guardada pelo consumidor */;
    var networkChanged = /* comparação própria de endereço ou ASN com o da sessão: só o booleano, ou null */;
    var refresh = await sentomaru.RefreshWebDbscSessionAsync(new WebDbscRefreshRequestDto
        { SessionRef = sessionRef, Jwt = jwt, Audience = "https://loja.example.test/auth/dbsc/refresh", NetworkChanged = networkChanged }, ct);
    // consultivo: o consumidor decide o cookie curto; os sinais seguem para as avaliações
    var fraud = new FraudEvaluationRequestDto { DeviceId = sessionRef }.WithDbscRefresh(refresh.Value);
    var web = SentomaruWeb.TryBuild("login", SentomaruWebSession.DbscSignals(refresh.Value));
    /* … EvaluateFraudAsync(fraud) e a avaliação web, como nas outras rotas … */
});
```

Com um único escopo, `AddSentomaruClient(configuração)` e `ISentomaruClient` sem chave fazem o mesmo. O teste `NamedSentomaruClientTests.The_dbsc_refresh_client_resolves_from_di_in_the_single_and_the_named_scope` resolve os dois registros e confere caminho, credencial e o repasse a Fraud.

- **O que não está provado:** nenhum navegador real (Chrome 146+ ou Edge) rodou o fluxo contra este código. O cabeçalho `Secure-Session-Registration`, as instruções de sessão e o cookie curto são do backend do consumidor e não estão neste pacote.

## 4.22.0 — repasse do lugar declarado (só acréscimo)

- `x-sentomaru-location` entra nos cabeçalhos repassados (`SentomaruExtractor.ForwardedHeaders`). O servidor o lê só para `conditions.geo`
  (`contracts/policy/geo-condition-v1.md`), em memória, sem guardar. O app pode enviá-lo sem assinar: assinado e listado no `Signature-Input`, ele
  também prova a origem. Sem o cabeçalho a regra de geo não julga (`GEO_UNKNOWN`). O país continua vindo do backend (`clientCountry`, ainda sem
  campo neste adaptador).

## 4.21.0 — repasse do permit e da reconciliação offline (só acréscimos)

- `ISentomaruClient.IssueOfflinePermitAsync` e `ReconcileOfflineAsync` (padrão: 501 `not-implemented`) repassam o pedido que o app assinou
  (`x-sentomaru-operation` = `offline_permit` / `offline_reconcile`) para `POST …/offline-permits` e `POST …/offline-permits/reconciliations`
  (contrato D-26, `offline-proof-chain-v1`). DTOs: `OfflineChainEnvelopeDto`, `OfflinePermitResponseDto`, `OfflineReconciliationResponseDto`,
  `OfflineItemResponseDto`. `SentomaruEnrollmentControllerBase` ganha `IssueOfflinePermitAsync` e `ReconcileOfflineAsync`, uma linha por rota.
- O permit é validado (id, semente, `maxItems` de 1 a 128, `validUntil` depois de `issuedAt`); a reconciliação passa pelas regras de
  `SentomaruOfflineVerdict.Parse` (`OfflineReconciliationResponseDto.ToVerdict()`): resposta que se contradiz ou com sinal fora dos três códigos
  do contrato vira 502 `invalid-response`. Cadeia rejeitada é **veredito** (200), não erro. `advisories` não muda o veredito.
- Chegam ao app: 400, 409 (`permit-open`), 403 `offline-disabled`, 404 `permit-unknown`, 410 `permit-expired`, além dos de sessão. Qualquer outro
  404/410 é problema do backend (502 `sentomaru-integration-error`). Nada muda no servidor.

## 4.20.0 — declaração do heartbeat por configuração (só acréscimo)

- `Sentomaru:HeartbeatFeatures` declara o que o consumidor ligou **sem código**: `MobileGate`, `RequireBinding`, `Fraud`, `MetricsExported` e
  `BindingTablePresent:{tabela}` (no máximo 8 nomes `[a-z0-9_-]{1,32}`). Exemplo por variável de ambiente:
  `Sentomaru__HeartbeatFeatures__MetricsExported=true`.
- Um `ISentomaruFeatureSource` continua opcional; o que ele preencher vence a configuração. O que nenhum dos dois declarar não é enviado
  (a Prontidão mostra "desconhecido", nunca "desligado").
- `FailOpen` não se declara aqui (a validação recusa): o heartbeat sempre envia `Sentomaru:FailOpen`.

## 4.19.0 — repasse da chave transacional (só acréscimos)

- `ISentomaruClient.CreateTransactionKeyChallengeAsync`, `EnrollTransactionKeyAsync`, `GetTransactionKeyStatusAsync` e
  `RevokeTransactionKeyAsync` (padrão: 501 `not-implemented`) com `TransactionKeyEnvelopeDto` (`{request, context?}`) e os DTOs de resposta.
  Postam o envelope em `POST …/transaction-keys/challenges`, `…/transaction-keys`, `…/transaction-keys/status` e
  `…/transaction-keys/revocations` (contrato `contracts/api/transaction-keys-v1.md`), com o mesmo JSON estrito, credencial e mapa de erros da
  reatestação. O app assina o pedido com `x-sentomaru-operation` = `tx_key_challenge`, `tx_key_enroll`, `tx_key_status` ou `tx_key_revoke`.
- `SentomaruClientResult.RetryAfterSeconds`: o `Retry-After` de uma recusa (o 429 após 8 desafios em 24 h), de 1 s a 24 h; nulo se ausente.
  O motivo do 422 `user-auth-not-proven` vem em `AttestationReason`, como no corpo do servidor.
- `SentomaruEnrollmentControllerBase` ganha `CreateTransactionKeyChallengeAsync`, `EnrollTransactionKeyAsync`, `GetTransactionKeyStatusAsync`
  e `RevokeTransactionKeyAsync`, uma linha por rota, como a reatestação. Chegam ao app o status, o `code`, o `attestationReason` do 422 e o
  cabeçalho `Retry-After` do 429; o 503 `verifier-unavailable` também. A revogação responde 204 sem corpo. O resto segue a regra das
  outras rotas (credencial do backend vira 502, indisponibilidade vira 503 `sentomaru-unavailable`).

### Operação escolhida pelo corpo (OperationRules)

Uma rota que cobre várias ações de negócio (por exemplo `PUT /api/PIM`, que salva, avança etapa e conclui a demanda) pode
ser avaliada com operações diferentes conforme o corpo, para que a política exija a assinatura transacional só na conclusão.
Quem escolhe é o servidor, pela configuração: o consumidor não escreve código nem tabela.

```json
"Sentomaru": {
  "OperationRules": {
    "pim-put": [
      { "Pointer": "/etapaAtual", "Values": ["6"], "Operation": "concluir_demanda" },
      { "Pointer": "/idStatusDemanda", "Values": ["7", "22"], "Operation": "concluir_demanda" }
    ]
  }
}
```

```csharp
[HttpPut("api/PIM")]
[SentomaruIntegrity("atualizar_demanda", OperationRules = "pim-put")]
public IActionResult Put([FromBody] DemandaDto dto) => ...;
```

- `Operation` do atributo é a operação padrão. A primeira regra do conjunto, na ordem configurada, cujo `Pointer` (JSON
  Pointer, RFC 6901, também aninhado: `/demanda/status`, `/itens/0/etapa`) encontra um dos `Values` no corpo troca a operação
  desta requisição. A operação escolhida é a avaliada, a gravada em `HttpContext.Items[SentomaruIntegrityAttribute.OperationItem]`,
  a dos logs e a do gancho de step-up.
- Comparação como texto: string JSON exata depois de `Trim`; número pelo valor invariante (`6`, `6.0`, `6e0`, `"6"` e `"06"`
  casam com `"6"`, porque o ASP.NET lê número de string nos padrões web); `true`/`false` pelo literal. Objeto, lista e `null`
  não casam.
- Nome de propriedade sem diferença de maiúsculas (`EtapaAtual` casa com `/etapaAtual`), como o model binding. Propriedade
  repetida, em qualquer caixa: basta **uma** ocorrência casar para a regra casar.
- Corpo que não é JSON, não se lê, está vazio ou passa de 64 KiB escolhe a operação da **primeira** regra do conjunto (a
  protegida), nunca a padrão. O corpo acima do limite continua 413 `body-limit`.
- O corpo é lido uma vez por requisição (o mesmo buffer de `EnableBuffering` e o mesmo limite de 64 KiB do extrator) e volta
  à posição zero para a action. Só o corpo é lido: valor na query string ou em cabeçalho não escolhe operação.
- Partida (`ValidateOnStart`, em todos os ambientes, também com `Enabled: false`): conjunto vazio, `Values` vazio ou com valor
  em branco, `Pointer` inválido (sem `/` inicial, segmento vazio, `~` fora de `~0`/`~1`) e `Operation` fora de
  `^[a-z0-9_-]{2,32}$` impedem o host de subir. Atributo de controller MVC que cita conjunto inexistente também (a mensagem
  diz a action). Fora do MVC, ou se a validação for contornada, o conjunto inexistente é 503 `integrity-unavailable`.
  Nomes de conjunto ignoram maiúsculas.
- **O app assina a operação escolhida.** O servidor confere que o `x-sentomaru-operation` assinado é a operação avaliada; se
  o app assinar `atualizar_demanda` num corpo que conclui a demanda, a avaliação é 403 `operation-context` (falha fechada, sem
  contornar a regra). O app, portanto, assina `concluir_demanda` quando conclui; as regras impedem que ele escape da operação
  protegida, não dispensam o nome certo na assinatura.
- Só no atributo e em `SentomaruEvaluationPipeline.DecideAsync` (`SentomaruEvaluationOptions.OperationRules`). O verificador de
  gateway (D-17) não tem a opção: cada rota da tabela dele tem operação fixa.

## 4.17.0 — observação web pronta (só acréscimos)

Uma chamada de registro e uma linha no ponto onde o host já valida o desafio de bot (CAPTCHA/Turnstile/similar). Sem banco, sem migração, sem worker nem armazenamento próprio no host. Desligado por padrão: com `Enabled` falso nada é enviado nem gravado.

```csharp
// Program.cs (depois de AddSentomaruClient): o único diretório que o pacote precisa
services.AddSentomaruWebObservation(o =>
{
    o.Enabled = builder.Configuration.GetValue<bool>("Sentomaru:Web:Enabled");
    o.OutcomeDirectory = "/var/lib/app/sentomaru-web";
});

// onde o host valida o desafio (injete ISentomaruWebObserver); passed: true | false | null (sem veredito)
observer.ObserveChallenge("login", passed);
```

Há também `AddSentomaruWebObservation(IConfiguration, "Sentomaru:Web")` (seção com as mesmas opções).

- **Fonte única.** Só o desafio tem fonte: passou = `NOT_DETECTED`, falhou = `DETECTED`, ausência/erro/ignorado = `UNKNOWN` (`SentomaruWebChallengeState` também serve). Os outros quatro sinais do catálogo vão **sempre `UNKNOWN`, nunca `NOT_DETECTED`**. A resposta é só consultiva e nunca muda o que o usuário vê.
- **Sem espera, sem repetição.** `ObserveChallenge` volta na hora; a chamada tem prazo próprio (`Deadline`, 1 s) e qualquer falha, recusa ou tempo esgotado só vira contador. Só age com `SentomaruClientOptions.Enabled` também ligado. `ObserveChallengeAsync` espera o fim (testes, desligamento). `Operations` é uma lista opcional de nomes permitidos; vazia, vale qualquer nome `[a-z0-9._-]{1,64}` (passe constantes, nunca id de conta, pedido ou sessão).
- **Contadores.** `SentomaruWebObservationMetrics` (por operação e resultado: `skipped`, `build-null`, `200`/código HTTP, `exception`, `timeout`, `outcome-recorded`, `outcome-skipped`, `outcome-failed`) e o medidor `Sentomaru.AspNetCore.Web` (`sentomaru.web.observations`) para OpenTelemetry/Prometheus.
- **Desfecho por célula, em arquivo.** Cada resposta válida soma 1 na célula (dia UTC, operação, cinco estados, ação avaliada, versão da política): sem conta, sessão, aparelho, IP nem hora. Os contadores ficam em `OutcomeDirectory`, um arquivo JSON por dia e por processo (escrita atômica; vários processos dividem o diretório sem travar um ao outro, a leitura junta os arquivos; dias com mais de `OutcomeRetentionDays`, 90, são apagados). Sem `OutcomeDirectory` os contadores ficam em memória. Resposta inválida (sem versão de política, ação fora de `allow`/`challenge`/`defer`) e falha de gravação não chegam ao chamador.
- **Tabela semanal.** O serviço de exportação vem registrado pela mesma chamada e escreve `web-outcome-table-v1` (`contracts/web/web-outcome-table-v1.md`) como arquivo, um por semana fechada (segunda a segunda, UTC) e versão de política, em `OutcomeDirectory/tables` (ou `ExportDirectory`), sem reescrever o existente. Célula com menos de 5 avaliações é omitida; tudo sai `unlabeled` (sem fonte de rótulo). Não há endpoint nem envio a ninguém. `ExportEnabled = false` desliga. `SentomaruWebOutcomeTable.Build` é o builder puro.
- **Ponto de extensão opcional.** `ISentomaruWebOutcomeStore` (`RecordAsync`, `ReadAsync`) só existe para quem quiser outro armazenamento: `services.AddSingleton<ISentomaruWebOutcomeStore, MeuStore>()`. Não é o caminho padrão.

## Mensagem ao usuário final (só acréscimos)

`SentomaruUserMessage` traz o texto padrão de uma operação bloqueada (`pt-BR`, `en`, `es`: "Algumas operações críticas estão bloqueadas até a aprovação…"), a resolução de idioma e o mapa de código de recusa para situação (`contracts/sdk/user-message-v1.md`). Com `SentomaruClientOptions.IncludeUserMessage = true` o corpo de recusa (401 `proof-required`/`challenge-required`, 403, 5xx) ganha o membro `message`, no idioma de `Accept-Language`; `UserMessages` troca o texto por idioma (em branco = padrão). Desligado por padrão: o corpo de recusa é contrato que os apps já leem e fixam, então segue idêntico até o host ligar. Código e status nunca mudam; `operation-replayed`, `caller-context-missing` e `body-limit` não levam mensagem; o texto não traz código nem motivo.

## 4.16.0 — avaliação web de política (só acréscimos)

O backend do consumidor que observa sinais web (catálogo fechado) pergunta à política `channel: web` do escopo (`contracts/web/web-evaluation-v1.md`):

```csharp
var request = SentomaruWeb.TryBuild("checkout", [(SentomaruWebSignals.CookieReplayNoProof, SentomaruWebSignalStates.Detected)]);
if (request is not null)
{
    var result = await client.EvaluateWebAsync(request, ct);   // POST /v1/{org}/{app}/{env}/web/evaluations
    if (result.Succeeded) { var seen = result.Value!.EvaluatedAction; /* o consumidor decide; nunca bloqueie só por isto */ }
}
```

- **Sempre consultiva.** `Advisory` é `true`, `Mode` é `shadow` e `Recommendation` nunca é `challenge` nem `deny`; resposta que diga outra coisa vira `502 invalid-response`. `EvaluatedAction` é o que as regras diriam. Um sinal web é **declaração** do backend ou do navegador: pode ser forjado ou suprimido, e não decide sozinho.
- **`SentomaruWeb.TryBuild`** devolve `null` para operação fora de `[a-z0-9._-]{1,64}`, sinal fora do catálogo, estado fora de `DETECTED`/`NOT_DETECTED`/`UNKNOWN`, sinal repetido ou mais de 16: o servidor responderia `400 web-evaluation-format` para o corpo inteiro. Sinal que você não lista o servidor lê como `UNKNOWN`, nunca como limpo.
- Escopo sem política web ativa: `200` com `PolicyId` nulo, `defer` e `WEB_POLICY_NONE`. Precisa de um Sentomaru com a migração 0126.
- `EvaluateWebAsync` tem implementação padrão 501 `not-implemented`: um cliente escrito antes da 4.16.0 continua compilando. Nada é enviado além de operação e sinais: sem sessão, cookie, conta, usuário, IP, User-Agent ou URL.

## 4.15.0 — leitor do veredito da reconciliação offline (só acréscimos)

O backend do consumidor que repassa a reconciliação do app (D-26) e guarda a resposta ganha o mesmo leitor puro que os SDKs Android, Dart e Swift já têm:

```csharp
var verdict = SentomaruOfflineVerdict.Parse(responseBody);   // null quando não é um veredito bem formado
if (verdict is { Accepted: true, Advisories.Count: > 0 }) { /* prova mais fraca: o consumidor pondera */ }
```

- **`Signals`** só guarda os três códigos do contrato (`offline_clock_tampered`, `offline_chain_broken`, `offline_chain_gap_detected`); código fora deles, ou resposta que se contradiz (aceita com sinal, recusada sem), não é veredito (`null`).
- **`Advisories`** (v1.18) diz o que o veredito não pôde conferir (hoje `offline_boot_unavailable`). **Não é sinal e nunca muda `Accepted`.** Código desconhecido é mantido, repetição cai, lê no máximo 8, e lista ausente ou malformada vira lista vazia: nunca é motivo para recusar o veredito.
- Não chama o Sentomaru e não decide nada; o Índice de Risco não lê o aviso.

## 4.26.0: sinais para avaliação de Fraude v1.1

`FraudEvaluationRequestDto` aceita `TransactionSignals`, `BehaviorSignals` e `ThreatSignals`.
Cada grupo e campo nulo fica fora do JSON. Um `false` explícito informa que o sinal foi verificado e não detectado.
Se o servidor puder preencher as ameaças a partir do snapshot assinado da instalação, deixe `ThreatSignals` nulo.
A inclusão dos campos não ativa avaliação nem muda o tratamento da decisão no consumidor.

Consulte o contrato de Fraude v1.1 entregue com a integração para os códigos aceitos e a origem dos dados.

## 4.25.0: rotas de prova de sessão web (só acréscimos)

Para o backend que recebe requisições assinadas pelo `@ebees/sentomaru-web` (contrato `contracts/web/web-session-routes-v1.md`). Três métodos novos no `ISentomaruClient`, todos com a credencial `consumer` do escopo e o padrão 501 nas implementações antigas:

- `RegisterWebSessionKeyAsync(new WebSessionKeyRequestDto { SessionRef, KeyId, PublicKey, SubjectRef })`: registra a metade pública da chave da sessão (`registered` ou `same`).
- `DeleteWebSessionKeyAsync(sessionRef)`: apaga a chave da sessão (saída, pedido do titular). Ajuda a não gastar o limite de 3 chaves distintas por `subjectRef`.
- `IssueWebSessionNonceAsync(sessionRef)`: nonce de uso único para a próxima assinatura (5 minutos).
- `CheckWebSessionProofAsync(SentomaruWebSession.ProofFrom(Request, sessionRef, corpo))`: o Sentomaru confere a assinatura e gasta o nonce. A resposta é consultiva (`state`, `outcome`, três sinais).

`fraudRequest.WithSessionProof(prova)` leva os três sinais da prova ao `webSignals` da avaliação de Fraud (`DETECTED` vira `true`, `NOT_DETECTED` vira `false`, `UNKNOWN` fica de fora). `ProofFrom` usa o método, o host, o caminho e a consulta que o próprio backend vê: ponha `UseForwardedHeaders` com os proxies conhecidos antes. Corpo acima de 32 KiB dá `null` (tratar como não provado). Precisa de um Sentomaru com a migração 0137. O guia do consumidor .NET + Angular faz parte da documentação de integração entregue ao cliente.

## 4.24.0: sinais de sessão completos e mais de um escopo no mesmo host (só acréscimos)

### Atualizando de 4.23 para 4.24 (nota para o time do ExampleBackend)

**Nada quebra.** 4.24.0 só acrescenta: o registro sem nome (`AddSentomaruClient(configuration)` ou `AddSentomaruClient(options => …)`), a avaliação com `WithContext` e `WithWebSignals` e o `ISentomaruClient` sem chave continuam como na 4.23. Trocar a versão do pacote já basta para o que roda hoje; o restante é opt-in.

1. **Atualize o pacote** para `Sentomaru.AspNetCore` 4.24.0 (publicado a partir do `main`, depois do merge). Rode os testes de vocês sem mudar código.
2. **Sinais de sessão (opcional).** Acrescente `.WithSessionSignals(...)` à avaliação. Os campos, todos opcionais e omitidos enquanto nulos: `ipAddress`, `isDatacenterOrTor`, `isVpnOrProxy`, `countryCode`, `clientUserAgent`, `userAgentMismatch`, `geoDistanceKm`, `timeDifferenceMinutes`, `recentAccountsOnDevice`, `callActive`, `screenShared` e `credentialChangedSecondsAgo` (este já existia). Declare só o que o backend de vocês **observou**: ausente nunca vale `false` nem `0`. `ipAddress` e `clientUserAgent` são os mais sensíveis: mande só se a base de privacidade de vocês permitir, e saiba que o IP só alimenta os contadores de `risk-geo` (nunca o score) e o User-Agent só troca o marcador de evidência da regra de divergência; quem pontua é `userAgentMismatch`, que vocês declaram. Detalhes e limites de cada campo na seção abaixo.
3. **Um cliente por escopo (opcional).** Para falar com os dois escopos web (e o do app) no mesmo host, registre cada um por nome e injete por chave. O registro sem nome pode ficar junto.

Exemplo mínimo com dois escopos. `appsettings.json` (o token vai para o secret store, não para o arquivo versionado; `PublicBaseUrl` ou `KnownProxies` é exigido fora de `Development`, como no registro sem nome):

```json
{
  "Sentomaru": {
    "Sites": {
      "onigashima-app":        { "BaseAddress": "https://<servidor-sentomaru>", "PublicBaseUrl": "https://<site-do-app>",        "Org": "ebees", "App": "onigashima-app",        "Env": "prd" },
      "onigashima-conectamei": { "BaseAddress": "https://<servidor-sentomaru>", "PublicBaseUrl": "https://<site-do-conectamei>", "Org": "ebees", "App": "onigashima-conectamei", "Env": "prd" }
    }
  }
}
```

`Program.cs`, com o token de cada escopo vindo de `Sentomaru:Sites:<nome>:WorkloadToken` no secret store:

```csharp
foreach (var site in new[] { "onigashima-app", "onigashima-conectamei" })
    builder.Services.AddSentomaruClient(site, o => builder.Configuration.GetSection($"Sentomaru:Sites:{site}").Bind(o));
```

Uso, depois da decisão do login (a resposta ao usuário não espera o Sentomaru):

```csharp
public sealed class LoginFraud([FromKeyedServices("onigashima-conectamei")] ISentomaruClient sentomaru)
{
    public Task<SentomaruClientResult<FraudEvaluationResponseDto>> EvaluateAsync(string deviceId, string userId, string clientIp, CancellationToken ct)
    {
        var request = new FraudEvaluationRequestDto { DeviceId = deviceId, SubjectId = userId }
            .WithContext(platform: "web", attestationLevel: "not-covered", operation: "web_login")
            .WithSessionSignals(ipAddress: clientIp);   // só o que foi observado
        return sentomaru.EvaluateFraudAsync(request, ct);
    }
}
```

Cada cliente nomeado usa a credencial e o caminho `/v1/{Org}/{App}/{Env}/…` **do seu escopo**, e a avaliação de um escopo não conta para a Prontidão do outro. O cliente nomeado não roda o heartbeat do consumidor nem o filtro `[SentomaruIntegrity]` (limites abaixo). Ensaio local com os dois clientes e os doze campos: `docs/sdk/provas/ensaio-examplebackend-adaptador-4-24-2026-11-30.md`.

**1. `WithSessionSignals`.** `FraudSessionSignalsDto` leva agora todo o conjunto de sessão que o servidor já lê (`contracts/fraud/api-v1.md`, regras de sessão), com os mesmos nomes JSON e **omitido enquanto nulo** (nunca `false` ou `0` por padrão). O auxiliar segue o padrão do `WithContext`:

```csharp
var request = new FraudEvaluationRequestDto { DeviceId = deviceId, SubjectId = userId }
    .WithContext(platform: "web", attestationLevel: "not-covered", operation: "web_login")
    .WithSessionSignals(ipAddress: clientIp, clientUserAgent: userAgent, userAgentMismatch: false, credentialChangedSecondsAgo: 600);
```

Argumentos: `ipAddress`, `isDatacenterOrTor`, `isVpnOrProxy`, `countryCode`, `clientUserAgent`, `userAgentMismatch`, `geoDistanceKm`, `timeDifferenceMinutes`, `recentAccountsOnDevice`, `callActive`, `screenShared`, `credentialChangedSecondsAgo`. Argumento nulo mantém o que o pedido já tinha; sem nenhum argumento o pedido volta igual.

- **O que o servidor recusa:** só `credentialChangedSecondsAgo` fora de 0 a 2592000 (`400 fraud-evaluation-format`, a avaliação inteira cai). O adaptador **descarta** esse valor em vez de enviá-lo.
- **Limites do próprio adaptador** (higiene, não regra do servidor): `ipAddress` é um literal IPv4 ou IPv6 (enviado na forma canônica; porta, escopo `%` ou nome de host são descartados); `countryCode` são duas letras ASCII (enviado em maiúsculas); `clientUserAgent` não pode ser em branco nem ter caractere de controle (cortado em 512); `geoDistanceKm` finito de 0 a 20100; `timeDifferenceMinutes` finito de 0 a 525600; `recentAccountsOnDevice` de 0 a 10000. Valor fora disso não é enviado.
- **O IP só alimenta os contadores de país, região e ASN do módulo de geografia de risco** (`GET …/admin/risk-geo`), **depois** da avaliação gravada e só nos escopos em que esse módulo está ligado. **Nunca entra no score, na decisão nem nos códigos de motivo**, e não é guardado com a avaliação (a evidência diz só `ip-declared`). `countryCode` é aceito e não pontua regra nenhuma.
- **O User-Agent só alimenta o marcador da regra de divergência** (a evidência passa de `Mismatch` para `ua-declared`): não é lido, guardado nem devolvido. Quem pontua é `userAgentMismatch`, declarado por você.
- Os sinais booleanos e os números **pontuam** as regras de sessão (`SESSION_DATACENTER_OR_TOR`, `SESSION_VPN_OR_PROXY`, `SESSION_UA_MISMATCH`, `SESSION_IMPOSSIBLE_TRAVEL`, `SESSION_MULTI_ACCOUNT_SPREE`, `SESSION_CALL_ACTIVE`, `SESSION_SCREEN_SHARED`) e são **declarações do seu backend, que o servidor não confere**. Envie IP e User-Agent só se a sua base de privacidade permitir; omiti-los não tira nada do score.

**2. Mais de um escopo no mesmo host.** `AddSentomaruClient(nome, configurar)` registra um escopo nomeado: opções nomeadas, um `HttpClient` nomeado e um `ISentomaruClient` **por chave** (serviços chaveados do .NET). Um host pode ter o escopo do app e os dois escopos web, cada um com a própria organização, app, ambiente e credencial:

```csharp
builder.Services.AddSentomaruClient(builder.Configuration);                                   // o registro de sempre, sem nome (inalterado)
builder.Services.AddSentomaruClient("onigashima-conectamei", o => builder.Configuration.GetSection("Sentomaru:Sites:onigashima-conectamei").Bind(o));
builder.Services.AddSentomaruClient("onigashima-app", o => builder.Configuration.GetSection("Sentomaru:Sites:onigashima-app").Bind(o));

// uso
public sealed class LoginFraud([FromKeyedServices("onigashima-conectamei")] ISentomaruClient sentomaru) { /* … */ }
```

- O registro sem nome continua como era e pode conviver com os nomeados. O nome é o da chave; um nome que ninguém registrou não resolve.
- As opções nomeadas passam pela **mesma validação de partida** (`https`, `PublicBaseUrl` etc.); o cliente nomeado usa o `BaseAddress`, o `Timeout` e o `WorkloadToken` das **suas** opções, e o caminho `/v1/{Org}/{App}/{Env}/…` das suas opções.
- **O cliente nomeado não roda o heartbeat do consumidor** (o serviço de fundo lê só o registro sem nome); o registro nomeado também não liga a observação web nem o filtro `[SentomaruIntegrity]`, que continuam usando o `ISentomaruClient` sem chave.
- Cada resolução devolve um cliente novo (transiente) sobre o `HttpClient` da fábrica; a credencial de um escopo nunca é a de outro (teste `NamedSentomaruClientTests`).

## 4.23.0: `webSignals` e o `deviceId` web na avaliação de Fraud (só acréscimos)

O backend de um site web (sem SDK móvel) avalia o login em `fraud/evaluate`. O DTO ganhou `WebSignals` e dois auxiliares; o contrato dos sinais é `contracts/fraud/api-v1.md` (W-10/W-11) e a regra de declaração é a de `contracts/web/web-evaluation-consumer-examplebackend-v1.md`.

```csharp
var deviceId = SentomaruFraud.WebDeviceId(tenantId, userId, "chrome-windows");   // opcional, opção A: sem coleta
var request = new FraudEvaluationRequestDto { DeviceId = deviceId, SubjectId = userId }
    .WithContext(platform: "web", attestationLevel: "not-covered", operation: "web_login")
    .WithWebSignals(challengeResult: SentomaruFraudChallengeResults.Passed);       // só o que o backend de fato observou
var fraud = await client.EvaluateFraudAsync(request, ct);
```

- **Ausente nunca é limpo.** Um argumento `null` de `WithWebSignals` sai **omitido** do corpo, nunca como `false`. Passe `true` ou `false` só quando o backend conferiu (`false` = "conferi e não detectei"). Sem nenhum argumento o pedido volta igual. `challengeResult` é `passed`, `failed`, `not-presented` ou `unavailable`; outro valor é descartado. Só `failed` pontua (peso zero hoje, observe); `passed` nunca é crédito.
- **`Content-Type: application/json` exato, sem `charset`.** O cliente do adaptador já monta assim; um `PostAsJsonAsync` próprio manda `; charset=utf-8` e a API responde `400 json-format`.
- **Corpo sem nulos.** `subjectId`, `transactionId`, `deviceSignals`, `sessionSignals`, `context` e `webSignals` saem omitidos enquanto nulos (antes da 4.23.0 os quatro primeiros saíam como `null`; o servidor lê os dois do mesmo jeito).
- **`WebDeviceId` é opcional e é declaração, não aparelho.** `"web-" + hex minúsculo(SHA-256(UTF-8("{tenant}|{user}|{classe}")))[..32]`, 36 caracteres. É **por usuário** de propósito: uma classe compartilhada somaria pessoas diferentes na regra de velocidade. **Quem chama escolhe a classe**: família do navegador e sistema operacional, minúsculas, com hífen, **sem versão** (`chrome-windows`, `safari-ios`); com versão, cada atualização do navegador parece uma instalação nova. O adaptador não lê o `User-Agent`. Parte vazia ou com `|` é recusada (`ArgumentException`). Trocar de navegador na mesma conta aparece como instalação nova (`ACCOUNT_NEW_INSTALLATION`).
- **Só com servidor que conhece `webSignals` (W-10).** Um Sentomaru anterior recusa o membro.
- **Anti-ATO (4.35.0, Plano 46 / W-B11 + W-B12, #608, ExampleBackend#1819).** `WithAntiAtoSignals(leakedCredentialHit, ja4Automation, ja4Fingerprint, asnDatacenterOrTor, cdpAutomation)` declara os fatos que o backend observou; `WithLeakedCredentialCheck(resultado)` usa o resultado de `ISentomaruLeakedPasswordChecker` e só declara quando a consulta terminou (`Checked`): desligada, estourada ou com erro não declara nada, nunca "não vazou". Só o booleano vai no corpo; a senha, o hash e a contagem não. Um `ja4Fingerprint` fora do formato JA4 (36 caracteres) é descartado antes do envio. No servidor (contrato do Fraud v1.2) viram `WEB_LEAKED_CREDENTIAL_HIT`, `WEB_JA4_AUTOMATION`, `WEB_ASN_DATACENTER_OR_TOR` e `WEB_CDP_AUTOMATION` com **0 ponto**: não mudam score nem decisão. Um Sentomaru sem o contrato v1.2 recusa os membros.
- **Cabeçalhos da borda (4.35.0, W-B14 + #608; prova por segredo desde a 4.37.0, ver a seção 4.37.0).** `WithEdgeSignals(Request.Headers, opções)` lê `X-Sentomaru-Edge-Provider`, `-JA4` e `-ASN` dos conectores de `integrations/edge/*` **só** com `SentomaruEdgeSignalsOptions.TrustEdgeHeaders = true`, `X-Sentomaru-Edge-Auth` igual a `SharedSecret` e o provedor em `TrustedProviders` (padrão desligado: sem a borda na frente, o cliente forja esses cabeçalhos). O JA4 vai como `ja4Fingerprint`; o ASN declara `asnDatacenterOrTor: true` só se estiver na lista `DatacenterOrTorAsns` do integrador (o adaptador não baixa lista nenhuma); fora da lista não declara nada.
- **Versão:** 4.23.0 do pacote, **não publicado**; o pacote não segue a regra `1.0.0-rc.N` dos SDKs de cliente (não reiniciei a numeração: baixar de 4.22.0 para um `rc` quebraria a ordem das versões já usadas pelo ExampleBackend).

## 4.14.0 — rótulos de segmento na avaliação de Fraud (só acréscimos)

A calibração do Fraud (F-03c) segmenta por plataforma, versão do SDK, nível de atestação e operação, e o servidor só os guarda se a avaliação os declarar em `context` (migração 0122). O adaptador ganhou o campo e dois auxiliares:

```csharp
var request = new FraudEvaluationRequestDto { DeviceId = deviceHandle, SubjectId = accountId }
    .WithInstallation(HttpContext)
    .WithOperation(HttpContext)                                         // a operação da rota que o filtro protegeu (ex.: "pix.transfer")
    .WithContext(platform: "android", sdkVersion: "0.6.1", attestationLevel: "hardware-key-app-match");  // só o que o consumidor realmente sabe
```

- **O que o adaptador sabe sozinho:** só a operação (o nome declarado na própria rota, em `HttpContext.Items[SentomaruIntegrityAttribute.OperationItem]`, nunca lido do cliente). A resposta da avaliação não traz plataforma, versão do SDK nem nível de atestação: esses três só entram se quem integra os tiver (o app os envia ao backend, ou o backend os lê do que já guarda). Não os deduza do `User-Agent`.
- **Declarado, não verificado, nunca pontuado.** O campo só alimenta o relatório de calibração; não muda o score, a decisão nem a política.
- **Formato estreito, não vocabulário fechado.** Só `platform` (android, ios ou web) e `attestationLevel` (um degrau do `assurance-levels-v1` ou `not-covered`) são conjuntos fechados. `sdkVersion` é uma versão pontilhada de 2 a 4 partes numéricas com sufixo `-`/`+` opcional (até 32 caracteres); `operation` tem de 1 a 48 de `[0-9A-Za-z._-]`, começa com letra e não tem sequência de 5 dígitos. Esses dois são rótulos que o consumidor escolhe: o formato dificulta, mas não impede, pôr ali um identificador de pessoa (um nome curto cabe). **Envie só nomes de rota e de build, nunca id de conta, e-mail ou nome.** O servidor recusa a avaliação inteira (400 `fraud-evaluation-format`) se um membro sair do formato, por isso `WithContext` descarta o membro inválido em vez de enviá-lo.
- **Só com servidor 0122 ou mais novo.** Um Sentomaru anterior recusa o membro `context`. Sem chamar `WithContext`/`WithOperation`, o corpo é o mesmo da 4.13.0 (o membro sai omitido, não nulo).

## 4.12.0 — a instalação chega à avaliação de Fraud (só acréscimos)

`POST fraud/evaluate` só lê o histórico de atestação do servidor (regra `DEVICE_BOOT_STATE_CHANGED`) se o consumidor declarar `deviceSignals.installationId`. Até aqui nenhum consumidor enviava, e a taxa de divergência da reatestação ficava em zero por falta de entrada. O adaptador agora entrega o id da instalação que o próprio filtro já verificou:

```csharp
// Depois de [SentomaruIntegrity] ter avaliado esta requisição (a instalação vem de HttpContext.Items, nunca do corpo).
var request = new FraudEvaluationRequestDto { DeviceId = deviceHandle, SubjectId = accountId, TransactionId = operationId }
    .WithInstallation(HttpContext);                       // sem avaliação, recusada ou sem id: devolve o pedido como está
var fraud = await client.EvaluateFraudAsync(request, ct);  // POST /v1/{org}/{app}/{env}/fraud/evaluate
```

- **Declaração, não prova.** O id é do próprio consumidor; o servidor só o compara com o seu histórico, ignora um id que não pertence ao escopo (a resposta é a mesma de uma instalação sem histórico) e, desde a 0224, guarda o id declarado no log da avaliação exatamente como veio, sem confirmá-lo. Não passe um id lido do app ou do usuário.
- **Opcional.** Sem avaliação do Sentomaru na requisição, o campo fica de fora e nada falha. `WithInstallation(Guid)` serve a quem guardou o id de outra forma.
- **O que é enviado.** Só `deviceId`, `subjectId`, `transactionId`, `deviceSignals.installationId` e `sessionSignals.credentialChangedSecondsAgo` (0 a 2592000 s); o servidor recusa membros que não conhece, por isso o adaptador não envia outros.
- `ISentomaruClient.EvaluateFraudAsync` tem implementação padrão 501 `not-implemented`: um cliente escrito antes da 4.12.0 continua compilando.
- Quem chama `POST /fraud/evaluate` fica a cargo de quem integra; este adaptador só entrega o campo. Contrato: `contracts/fraud/api-v1.md`, seção "Declared installation id: who sends it".

## 4.7.0 — núcleo de decisão sem MVC (só acréscimos)

- `SentomaruEvaluationPipeline.DecideAsync(HttpContext, SentomaruEvaluationOptions, ILogger?)` é a decisão do
  `[SentomaruIntegrity]` sem MVC: devolve `SentomaruDecision` (`Kind` `Proceed` ou `Refuse`, `Reason`, `StatusCode`,
  `Error` com o mesmo corpo `SentomaruApiError` e `Evaluation`). Uma chamada avalia no máximo uma vez e grava os mesmos
  itens em `HttpContext.Items` (`ObservationItem`, `OperationIdItem`, `FirstAdmissionItem`, `StepUpProceededItem`).
- O atributo passa a delegar a ela: mesmos status, corpos, logs e itens da 4.6.0. Continuam no atributo só a execução
  da action e a liberação do operation id depois de um 5xx (J-01f).
- `SentomaruEvaluationOptions` traz `Operation`, `AssuranceLevel`, `AllowOperationReplay`, `PublicBaseUrlOverride` e
  `UseChallengeHandler` (padrão `true`, como o atributo). Com `false` (verificador de gateway, que não tem sessão para
  step-up), todo `challenge` vira 401 `challenge-required` e o `ISentomaruChallengeHandler` nunca é chamado.
- Para quem chama o núcleo: rode a operação **uma vez** num `Proceed`; num `Refuse`, responda `StatusCode` com `Error`
  como corpo JSON. `Reason` diz por que roda (`Verified`, `Observe`, `Disabled`, `FailOpen`, `StepUpProceeded`).
- Uso previsto: o verificador de gateway (the Sentomaru gateway verifier contract). Nada muda para quem só usa o
  atributo.
- **Correção de segurança:** com `PublicBaseUrl` (ou `PublicBaseUrlOverride`), um caminho que
  comece com `//` (ou `/\`) era uma referência de rede na resolução do `@target-uri`: `//evil.example/x` virava
  `https://evil.example/x`, e a API não confere o host. O `SentomaruExtractor` agora lança `UriFormatException` nesse
  caso e sempre que a autoridade resolvida difere da configurada; o atributo responde **400 `forward-format`** sem
  chamar o Sentomaru (antes, uma `UriFormatException` virava 503 `integrity-unavailable`). O
  `SentomaruEnrollmentControllerBase` já respondia 400 `forward-format`. A montagem continua sendo a resolução relativa
  (a canonização dos vetores não muda).
- **Validação de partida:** `PublicBaseUrl` com user info é recusado em qualquer ambiente.
- Paridade: os vetores de `verification/sdk/vectors/` e as mutações de um byte do `SdkVectorTests`, enviados
  por HTTP ao atributo (MVC) e ao núcleo chamado de um **endpoint mínimo de teste** (sem MVC e sem `UsePathBase`; não é o
  host do verificador, cuja paridade é do verificador), dão a mesma resposta e, quando há avaliação, o mesmo envelope
  byte a byte (`GatewayParityTests`; valores na seção 6 do contrato).

## 4.10.0 — vínculo do token do IdP ao hardware (só acréscimos)

Proposta ao dono (contrato the Sentomaru session bindings contract, OpenAPI v1.15). Desligado por padrão.

- **Configuração:** `Sentomaru:TokenBindingIdpIssuer` = o `iss` do seu IdP. Com ele, o filtro calcula `externalTokenBindingHash = SHA-256(org:app:idpIssuer:sub:tokenIdentifier)` com os claims do **principal já autenticado** (`sub`; `sid`, senão `jti`) e o envia na avaliação. O adaptador nunca lê nem envia o token.
- **Registro (no login):** depois de inscrever/renovar o aparelho, chame `BindSessionAsync` com `installationId`, `grantSessionId` (o grant vivo), um `subjectRef` que seja pseudônimo (nunca e-mail, CPF ou nome), o mesmo hash (`SentomaruTokenBinding.ForPrincipal`) e o slug do emissor. A cada refresh do IdP, `RotateSessionBindingAsync` troca o hash sem nova atestação. `ClearSessionBindingAsync` apaga o vínculo (pedido do titular).
- **Falha fechada:** grant vinculado + avaliação sem hash (claim ausente, IdP não configurado) = `403 token-hardware-mismatch`. Um `sid`/`jti` vazio faz o hash voltar a ser estável por usuário; o adaptador se recusa a calcular nesse caso (devolve nulo).
- **Limite:** prova que o token apresentado é o registrado para aquele aparelho; não prova quem é o usuário (isso é do IdP) e depende de você validar o token antes (o adaptador confia no principal que o ASP.NET autenticou).

## 4.9.0 — repasse da reatestação (só acréscimos)

- `ISentomaruClient.IssueReattestationChallengeAsync` e `ReattestAsync` (padrão: 501 `not-implemented`) e os DTOs
  `ReattestationEnvelopeDto`, `ReattestationChallengeResponseDto`, `ReattestationResponseDto`. `SentomaruEnrollmentControllerBase`
  ganha `IssueReattestationChallengeAsync` e `ReattestAsync`, uma linha por rota, como a inscrição e a renovação:
  `POST …/reattestations/challenges` e `POST …/reattestations` (contrato the Sentomaru re-attestation API contract).
- Chegam ao app: 400, 401 `proof-invalid` e `challenge-invalid`, 403 `reattestation-disabled`, `reattestation-unsupported`,
  `session-expired` e as demais recusas de sessão, 409, 429 e 503 `verifier-unavailable` (o desafio não foi consumido; o SDK
  tenta mais uma vez). O resto segue a regra das outras rotas (credencial do backend vira 502, indisponibilidade vira 503).
- **Limite:** o cabeçalho `Retry-After` do 429 não é repassado; o SDK usa o intervalo padrão de "agora não".

## 4.6.0 — desafio `reattest` (só acréscimos)

- `reattest` passa a ser um tipo conhecido (contrato v1.10): `SentomaruChallengeKinds.Reattest`,
  `SentomaruChallengeKinds.Closed` (`fresh_signals`, `step_up`, `reattest`) e `SentomaruChallengeKind.Reattest`
  (declarado depois de `Unknown`, para os valores da 4.5.0 não mudarem de número).
- O corpo do 401 é o mesmo da 4.5.0 com o tipo:
  `{"code":"challenge-required","attestationReason":null,"challengeKind":"reattest"}`.
- **O gancho `ISentomaruChallengeHandler` nunca roda para `reattest`**, nem um que devolveria `Proceed`: quem confere é
  o Sentomaru, na próxima avaliação. O app chama `reattest()` (a reatestação) e repete a operação uma vez com
  nonce novo; o adaptador não guarda estado nem repete nada.
- A política pode exigir uma reatestação recente aprovada pelo servidor antes de uma operação
  (`reattestationMaxAgeSeconds`). O estado da reatestação não chega ao consumidor: só o `reasonCode` da regra e o tipo.
- A 4.5.0 já entrega o mesmo 401 com `challengeKind: reattest` (tipo desconhecido, bruto, sem gancho); a 4.6.0 só dá
  nome ao tipo (`KnownChallengeKind` vale `Reattest` em vez de `Unknown`).
- **Mudança de comportamento para quem testa `KnownChallengeKind`:** um `switch` escrito contra a 4.5.0 com um ramo
  `Unknown` (ou `default`) para "tipo novo" deixa de receber `reattest`, que passa a cair em `Reattest`. Quem só repassa
  o tipo lê o valor bruto (`EvaluationResponseDto.ChallengeKind` ou `SentomaruObservation.ChallengeKind`), que não
  mudou. A 4.5.0 não foi publicada; a primeira publicação já sai com os dois.

## 4.5.0 — tipo do desafio e gancho de step-up (só acréscimos)

- O filtro lê `challengeKind` da avaliação (contrato v1.9). Num veredito `challenge` com tipo, o corpo do 401
  `challenge-required` leva o tipo bruto, conhecido ou não:
  `{"code":"challenge-required","attestationReason":null,"challengeKind":"step_up"}`. Sem tipo, o corpo é o da 4.4.0.
- Tipo desconhecido por esta versão (na 4.5.0, por exemplo `reattest`): não é descartado. Sai bruto no 401, em
  `SentomaruObservation.ChallengeKind` (só em veredito `challenge`) e em `EvaluationResponseDto.ChallengeKind`;
  `KnownChallengeKind` vale `SentomaruChallengeKind.Unknown`. Nunca chama o gancho de step-up: a resposta é a da 4.4.0
  com o tipo. O consumidor vê um tipo novo sem versão nova do adaptador. Valor que não é um token de tipo (minúscula,
  depois até 31 minúsculas, dígitos ou `_`) é lido como `Unknown`, não chama o gancho e não vai para o 401 nem para a
  observação; `EvaluationResponseDto.ChallengeKind` guarda o valor sem filtro. `observedRules` (regras casadas em `stage: observe`) fica legível em
  `EvaluationResponseDto` e não muda nada no filtro.
- `fresh_signals`: o achado some com um snapshot assinado e novo; o Sentomaru confere sozinho na próxima requisição.
- `step_up`: o consumidor pede ao usuário uma reautenticação ou confirmação. **O Sentomaru não verifica o step-up** e
  não guarda estado dele; só recomenda.
- Gancho opcional `ISentomaruChallengeHandler` (registre no DI). É chamado com `SentomaruChallengeContext` (operação,
  tipo, códigos de motivo, `HttpContext`) e devolve `Refuse` (padrão, igual à 4.4.0) ou
  `Proceed` (o consumidor já fez o step-up na sessão dele; a action roda).
  - Só em `ZeroTrust` e só para `challenge` com `step_up`. Nunca roda para `deny`, `fresh_signals`, tipo desconhecido,
    desafio sem tipo nem em `Observe`.
  - Gancho que lança exceção recusa (401). Sem gancho, tudo é como na 4.4.0 (teste
    `ChallengeHandlerAdapterTests.Without_a_hook_the_filter_answers_as_4_4_0`).
  - Requisição com id de operação assinado: o gancho não é chamado (401), nem com `AllowOperationReplay`. O Sentomaru
    só registra um `allow`; num desafio liberado `FirstAdmission` seria nulo e nada impediria a mesma operação de rodar
    de novo na nova tentativa.
  - Depois de um `Proceed`, o `SentomaruObservation` continua dizendo `challenge` (o que o Sentomaru recomendou) e
    `HttpContext.Items[SentomaruIntegrityAttribute.StepUpProceededItem]` é `true`. Um filtro do consumidor que lê a
    observação confere as duas coisas.
  - O corpo sem `challengeKind` igual ao da 4.4.0 vale com o serializador padrão do ASP.NET Core (`System.Text.Json`);
    com `AddNewtonsoftJson` o campo nulo pode sair como `"challengeKind":null`.
  - Loop de step-up: depois da reautenticação o sinal continua DETECTED e a próxima requisição desafia de novo. O gancho
    é onde o consumidor guarda "step-up feito nesta sessão há X minutos". O exemplo
    `integrations/samples/aspnetcore-third-party/StepUpHandler.cs` (step-up falso) aceita um login com `auth_time` de até
    5 minutos.
- Uma regra `enforce` num consumidor em `Observe` não recusa nada: `Observe` nunca bloqueia.

## 4.4.0 — o consumidor lê o que o filtro observou (acréscimos e uma mudança em ZeroTrust)

- Depois de avaliar (Observe e ZeroTrust), `[SentomaruIntegrity]` grava um `SentomaruObservation` em
  `HttpContext.Items[SentomaruIntegrityAttribute.ObservationItem]`, lido por `SentomaruIntegrityAttribute.Observation(ctx)`:
  status HTTP da avaliação, código da recusa (`installation-suspended`, `session-unavailable`, ...), ação recomendada do
  veredito e a instalação cuja chave verificou a prova.
- Uso: um filtro do consumidor que roda **depois** do atributo impõe estados explícitos da instalação para as próprias
  sessões (ex.: sessão móvel vinculada a uma instalação suspensa) sem avaliar a mesma prova de novo. O nonce é de uso
  único: uma segunda avaliação seria `replay` e sujaria a medição.
- A observação traz também `ProofStatus` (`valid` quando a assinatura verificou; nulo numa recusa). Corpo acima de
  64 KiB é gravado como 413 `body-limit`; falha da avaliação (exceção no cliente que não seja cancelamento) como 503
  `integrity-unavailable` — em ZeroTrust a resposta é a mesma de uma indisponibilidade (antes a exceção escapava do
  filtro), em Observe a ação continua rodando.
- `ISentomaruClient.GetInstallationAsync(id)` (GET `installations/{id}`, credencial do workload): estado `active`,
  `suspended` (com `suspendedUntil`) ou `revoked` da instalação do escopo. Serve ao consumidor que já sabe qual
  instalação está por trás da sessão (vínculo verificado antes) e precisa impor o estado numa requisição que não pode
  avaliar, como upload multipart que o app não assina. Não é prova: não diz quem enviou a requisição. Implementações
  próprias de `ISentomaruClient` herdam o padrão 501 `not-implemented`. Exige o servidor com o campo `state`.
- Observe continua sem bloquear sozinho; quem decide é o consumidor.

## 4.3.0 — suspensão temporária chega ao app (só acréscimos)

- `SentomaruEnrollmentControllerBase` repassa ao app o 403 `installation-suspended` (resposta por instalação: suspensão
  temporária, manual ou por regra). Em 4.2.0 ele virava 502 `sentomaru-integration-error`. O app espera e tenta de novo
  mais tarde; **não** reinscreve. Revogação (quarentena) continua `session-unavailable`, que o SDK 0.9.0 trata como
  `EnrollmentRequired`.
- **Ordem obrigatória**: nenhuma política com regra `suspend` (nem suspensão manual de instalação em uso) antes de o
  consumidor rodar o 4.3.0; com 4.2.0 o aparelho suspenso vê 502 na renovação até a suspensão expirar.
- `[SentomaruIntegrity]` já repassava o status e o código da avaliação; nada muda nele.

## 4.2.0 — base do controller de inscrição (só acréscimos)

- **`SentomaruEnrollmentControllerBase`**: as três rotas que o app chama no backend do consumidor (desafio, inscrição e
  renovação) como métodos protegidos. O consumidor mantém o **seu** controller (rotas, atributos, autenticação, apelidos)
  e cada ação vira uma linha. No app Android, essas três rotas **não** podem ser chamadas pelo `OkHttpClient` com
  `addSentomaru`: o interceptor lança `SentomaruException` (`NotEnrolled` ou `EnrollmentRequired`) antes de enviar, porque
  ainda não há concessão para assinar. O app usa outro cliente, sem o interceptor, nelas ([SDK Android](../../sdk/android/README.md)).

  ```csharp
  [ApiController, Route("api/v1/integridade")]
  public sealed class IntegridadeController(ISentomaruClient c, IOptions<SentomaruClientOptions> o, ILogger<IntegridadeController> l)
      : SentomaruEnrollmentControllerBase(c, o, l)
  {
      [HttpPost("challenge")] public Task<IActionResult> Challenge([FromBody] SentomaruChallengeInput? i, CancellationToken ct) => IssueChallengeAsync(i, null, ct);
      [HttpPost("installations"), AllowAnonymous] public Task<IActionResult> Enroll(CancellationToken ct) => CompleteEnrollmentAsync(null, ct);
      [HttpPost("sessions"), AllowAnonymous] public Task<IActionResult> Renew(CancellationToken ct) => RenewSessionAsync(null, ct);

      // Obrigatório: decide se o chamador da sessão pode pedir um desafio (ex.: o tenant é um dos dele). null = segue.
      protected override Task<IActionResult?> AuthorizeCallerAsync(CallerContextDto caller, CancellationToken ct) =>
          Task.FromResult<IActionResult?>(null);
  }
  ```

- O que sai do código do consumidor: o interruptor (`Enabled=false` → 503 `sentomaru-disabled` sem chamar o Sentomaru),
  a conferência do ambiente (404 `sentomaru-env-unknown`), o envelope (`SentomaruExtractor` com `PublicBaseUrl` e
  `KnownProxies`, nunca `X-Forwarded-*` cru), o `application/json` exato que o guard do Sentomaru exige e o mapeamento
  das respostas.
- **Respostas:** 2xx com o valor tipado, **re-serializado pelo formatador JSON do host** (campo que o Sentomaru acrescentar
  e o DTO não tiver é descartado; com Newtonsoft os nomes só batem por camelCase, porque ele ignora `[JsonPropertyName]`);
  400, 409, 413, 422 e 429 com o código (o problema é o pedido do app); 401 só `proof-invalid` e `challenge-invalid` (o app
  pede um desafio novo) e 403 só `session-unavailable`, `session-expired`, `operation-context` e `enrollment-context`
  (URI assinada ou cabeçalhos de escopo que não batem com a rota: pedido do app, ou o `PublicBaseUrl` do backend errado). Qualquer outro 401/403 é a
  credencial, o escopo ou o direito do **backend** e vira 502 `sentomaru-integration-error` (log Error), porque um 401
  que chegasse ao app pode derrubar a sessão do usuário. 5xx ou Sentomaru fora vira 503 `sentomaru-unavailable`.
- **Desafio:** o chamador sai **sempre** do `ISentomaruContextResolver` da sessão (401 sem sessão, 403
  `caller-context-missing` sem chamador usável); o corpo só traz `PublicKeyPem`. Para recusar um chamador (por exemplo
  um tenant do qual o usuário não faz parte) sobrescreva `AuthorizeCallerAsync`.
- Os logs levam o status e o código do Sentomaru, nunca token, corpo nem identificador. Um código que não seja um slug
  curto (`[a-z0-9_-]`, até 64) nunca é repassado ao app: vira `integrity-error`.
- **Ao migrar de controllers copiados** (um serviço consumidor, por exemplo), mudam para o app: o desafio **exige sessão** (401
  `authentication-required` sem ela, em vez de aceitar sujeito e tenant do corpo), 403 `caller-context-missing` sem
  chamador usável, e os erros de repasse deixam de ser `renewal-format`, `enrollment_error` e `validation_error`
  (passam a `forward-format`, `body-limit`, 502 `sentomaru-integration-error` e 503 `sentomaru-unavailable`). O gate de
  ambiente (404 `sentomaru-env-unknown`) agora vale também para a inscrição; apelidos de rota como
  `/api/v1/.../{env}/...` continuam sendo do consumidor.

## 4.0.0 — chamador obrigatório, capacidades e origem da política (C-09, issues #142 e #143; incompatível)

- **Sem chamador, sem avaliação.** O `DefaultSentomaruContextResolver` não cai mais em `anonymous`/`default` quando a
  sessão não tem as claims de sujeito e tenant. O filtro recusa com **403 `caller-context-missing`** (log Error, o
  Sentomaru não é chamado); em `Observe` a ação roda e nada é enviado. `IssueChallengeAsync` também recusa um
  sujeito ou tenant vazio ou reservado sem fazer a chamada. A API do Sentomaru recusa os marcadores com 400
  `caller-context-reserved` **num desafio novo**. Uma instalação já inscrita com esses valores continua sendo
  avaliada, com um Warning e a métrica `sentomaru_reserved_caller_evaluations_total`.
- **`AllowAnonymousContext`** (padrão `false`): só em `Development`, usa os marcadores `development-anonymous`/
  `development-default`. Fora de `Development` o host não sobe com ela ligada.
- **`app.MapSentomaruCapabilities()`** (opt-in): `GET /integrity/capabilities`, sem prova, devolve só se a
  verificação está ligada e cada operação protegida com `enforced` (true = ZeroTrust; false = Observe; quando uma
  operação tem dois níveis, vale o mais fraco). Não tem token, endereço do Sentomaru, escopo, versão nem FailOpen. O que
  ela expõe (os nomes das operações protegidas) já está no binário do app. Opções: `RequireAuthorization`,
  `RateLimitingPolicy` (uma política do seu `AddRateLimiter`) e `MaxAge` (padrão 300 s). A resposta é calculada uma vez.
  O app (plugin `sentomaru_flutter` 0.7.0) e o job de publicação do app (guia de integração, seção 8, passo 9) a leem.
- **`EvaluationResponseDto.PolicySource`**: `published` ou `default` (política embutida). Quando vem `default`, o
  filtro registra um log Warning uma vez por processo (estado `SentomaruNotices`, singleton do `AddSentomaruClient`).
  O Error de requisição sem chamador sai no máximo uma vez por minuto.

**Migração para 4.0.0** (de 1.0.2, 2.x ou 3.x, acumulando as notas abaixo):

1. De 1.x: as mudanças da 2.0.0 (sem allow degradado em 503, validação de startup, token só pelo cofre).
2. De 2.x: a renomeação da 3.0.0, `DeviceTrustLevel` → `DeviceAssuranceLevel`, `TrustLevel` → `AssuranceLevel`
   (sem alias: não compila com o nome antigo).
3. Para 4.0.0: as rotas protegidas e as de desafio exigem login, e o seu `ISentomaruContextResolver` (ou as claims do
   padrão) identifica o chamador; um chamador sem claim deixa de ser avaliado como `anonymous` e passa a ser recusado.

**Ordem de deploy:** suba o consumidor para o adaptador 4.x **antes ou junto** com a API do Sentomaru que recusa os
marcadores no desafio. Um consumidor ainda num adaptador antigo que caia no fallback passa a receber 400
`caller-context-reserved` ao pedir um desafio. Teste de contrato para copiar:
`integrations/samples/aspnetcore-third-party/ConsumerContract.cs`.

## 3.1.0 — efeito único por operação (J-01f, só acréscimos)

- `x-sentomaru-operation-id` passa a ser repassado ao Sentomaru (o app o assina; ver `contracts/p0-http-profile.md`).
- `EvaluationResponseDto` ganha `OperationId` e `FirstAdmission`.
- Uma nova tentativa de um id já admitido (`FirstAdmission == false`) **não roda a action de novo**: 409
  `operation-replayed`. Uma action que guarda o resultado por id e o devolve na nova tentativa declara
  `[SentomaruIntegrity(..., AllowOperationReplay = true)]` e lê `HttpContext.Items[SentomaruIntegrityAttribute.OperationIdItem]`
  e `[FirstAdmissionItem]`.
- Quando a action de uma primeira admissão falha (exceção não tratada ou resultado 5xx), o filtro **libera** o id
  (`ISentomaruClient.ReleaseOperationAsync`), para que a nova tentativa do app volte a ser primeira admissão; se a
  liberação falhar, fica no log e a nova tentativa recebe 409 até o id expirar (24 h). Uma falha depois do filtro
  (na escrita da resposta, por exemplo) não é vista: o efeito é tratado como aplicado.
- Só um `allow` grava o id; uma recusa (`deny`/`challenge`) é reavaliada na nova tentativa. Depois de um `allow` gravado,
  o mesmo id com o mesmo conteúdo recebe esse `allow` mesmo que uma avaliação nova recusasse (a operação já foi admitida).
- **409 `operation-replayed` quer dizer "feita ou em andamento", não "deu certo":** uma nova tentativa que chega enquanto
  a primeira ainda roda recebe 409; se a primeira falhar e liberar o id, a próxima tentativa (com espera) é admitida. O
  app deve tratar o 409 como "consulte o resultado ou tente de novo mais tarde".
- Uma action protegida **não deve devolver 5xx depois de aplicar o efeito**: o 5xx libera o id e a nova tentativa
  aplicaria de novo. Um 4xx mantém o id (a nova tentativa recebe 409). A liberação não deve ser repetida por um
  handler de resiliência (uma liberação atrasada poderia apagar uma admissão mais nova).
- `Observe` ignora `FirstAdmission` (a action sempre roda: é desprotegida por definição).
- `ISentomaruClient` ganhou `ReleaseOperationAsync` com implementação padrão (501), então implementações próprias
  continuam compilando.
- Sem o cabeçalho, nada muda.

## 3.0.0 — renomeação (versão nova de contrato)

- `DeviceTrustLevel` → `DeviceAssuranceLevel`; propriedade `TrustLevel` → `AssuranceLevel` e parâmetro `trustLevel` → `assuranceLevel` em `[SentomaruIntegrity]`. Membros `ZeroTrust` (padrão) e `Observe` inalterados. Sem alias: código que use o nome antigo não compila. Tabela completa em `the rename migration table of the vendor`.
- `x-sentomaru-signals` só é encaminhado quando chega com **um** valor; com vários valores é descartado (tratado como ausente = desconhecido).
- Sinais ausentes, descartados ou obsoletos em operação sensível da política (na política padrão embutida: `criar_demanda`, `concluir_demanda`, `checkout`) viram `challenge`, que este filtro responde com **401 `challenge-required`**. Até a 4.4.0 não há fluxo de step-up (a 4.5.0 acrescenta o gancho opcional para `step_up`, acima): na prática a operação fica bloqueada até o app mandar sinais válidos. É fail-closed por desenho.

- Publicação: o CI publica a 3.0.0 ao chegar na `main` (depois de todos os gates); versões são imutáveis (`--skip-duplicate`), correções saem como 3.0.x. **consumidores que ainda usam controllers copiados ficam em 2.x** até migrar.

## 2.0.0 — mudanças incompatíveis e migração (consumidores com controllers copiados)

- `RuntimeTrust` removido (enum hoje `DeviceAssuranceLevel`); use `Observe` só onde a operação é conscientemente desprotegida.
- `SentomaruClient` não devolve mais "allow degradado" em 503/timeout.
- Fora de `Development` o host não sobe com `FailOpen: true`, `BaseAddress` http, sem `PublicBaseUrl`/`KnownProxies`, ou com `Enabled: false` sem `DisabledAcknowledged`.
- Consumidor com controllers copiados: remover `FailOpen` e o `WorkloadToken` do `appsettings.json` versionado; configurar por variáveis `Sentomaru__BaseAddress` (https), `Sentomaru__PublicBaseUrl`, `Sentomaru__WorkloadToken` (secret store), `Sentomaru__Org/App/Env`. O token que esteve versionado no `appsettings.json` de um consumidor deve ser **revogado e rotacionado** (procedimento de rotação da operação do Sentomaru) — não reutilizar.
- O pacote passa a 2.0.0 (a 1.0.0 com `--skip-duplicate` nunca publicaria a correção).

Ou diretamente a partir da seção de configuração:

```csharp
builder.Services.AddSentomaruClient(builder.Configuration, "Sentomaru");
```

### 2. Protegendo Endpoints Críticos com `[SentomaruIntegrity]`

```csharp
[HttpPost("{id}/concluir")]
[SentomaruIntegrity("demanda_concluir")]
public async Task<IActionResult> ConcluirDemanda(long id, [FromBody] ConcluirDemandaDto dto)
{
    // Executado apenas se a prova RFC 9421 e as políticas de integridade forem aprovadas pelo Sentomaru
    return Ok();
}
```

### 3. Chamando o Cliente Manualmente (ex: Handshake de Challenge)

```csharp
[HttpPost("challenge")]
public async Task<IActionResult> IssueChallenge([FromBody] ChallengeRequestDto request, ISentomaruClient client)
{
    var result = await client.IssueChallengeAsync(request);
    if (!result.Succeeded)
    {
        return StatusCode(result.StatusCode, new { code = result.ErrorCode });
    }
    return Created("", result.Value);
}
```

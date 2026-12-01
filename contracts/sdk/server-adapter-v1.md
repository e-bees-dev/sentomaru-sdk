# Contrato dos adaptadores de servidor, v1 (`server-adapter-v1`)

**Estado:** S0 do desenho `docs/sdk/desenho-verificadores-servidor-2026-11-18.md`. Vale para os cinco portes em `integrations/{node,java,python,go,php}` e para o adaptador de referência `integrations/aspnetcore` (4.21.0). Nenhum porte está publicado nem revisado de forma independente; este contrato não os certifica.

## 1. O que um adaptador é, e o que não é

Um adaptador monta o envelope RFC 9421 da requisição **do consumidor**, chama `POST /v1/{org}/{app}/{env}/evaluations` com um token de workload e aplica a resposta com **falha fechada**. **Não verifica assinatura**: quem verifica prova, grant, nonce e política é o servidor Sentomaru. Texto de pacote, README ou mensagem de erro que sugira verificação local, certificação ou segurança absoluta viola o `AGENTS.md`.

## 2. Oráculo e precedência

1. O comportamento de referência é o do adaptador .NET (`SentomaruEvaluationPipeline`, `SentomaruExtractor`, `SentomaruClientOptions.Validate`, `SentomaruTokenBinding`), exercitado pelo teste xUnit `ServerAdapterVectorsTests` (projeto de testes do servidor).
2. Onde um porte difere do .NET **de propósito**, a diferença é uma **divergência declarada** (seção 8): tem `reason` e `ref` e aparece no arquivo de vetores. Diferença sem declaração é defeito (do porte ou do vetor) e reprova o teste .NET.
3. `contracts/api/gateway-verifier-v1.md` descreve o mesmo núcleo para o gateway; em conflito sobre o envelope, vale o código .NET.

## 3. Envelope (o que se envia)

| Campo | Regra |
|---|---|
| `operation` | do **contrato da rota** do consumidor, nunca de cabeçalho da requisição. Nome `^[a-z0-9_-]{2,32}$` (porte; ver divergência `operation-name-invalid`) |
| `request.method` | método em maiúsculas |
| `request.uri` | `@target-uri`: `publicBaseUrl` + caminho e query **como recebidos** (sem decodificar e recodificar). Sem `publicBaseUrl`: esquema e host da requisição; `X-Forwarded-Proto/Host` só valem de par listado em `knownProxies`. Autoridade resolvida diferente da configurada, `//host/x` e `/\host/x` são recusados (400 `forward-format`, sem chamar o Sentomaru). Os portes recusam também as formas hostis da seção 8 |
| `request.headers` | somente a lista permitida: `content-type`, `content-length`, `content-digest`, `x-sentomaru-profile`, `-org`, `-app`, `-environment`, `-session`, `-operation`, `-operation-id`, `signature`, `signature-input`, `x-sentomaru-signals` (um valor só; vários são descartados), `x-sentomaru-tx-signature`. `Authorization`, `Cookie` e todo o resto nunca saem |
| `request.body` | Base64 dos bytes **crus** (até 65536; acima, 413 `body-limit` sem chamar o Sentomaru; também com `Content-Length` ausente ou mentindo) |
| `context` | `subject` e `tenant` da sessão **autenticada pelo consumidor**; vazios ou nomes reservados (`anonymous`, `default`, após `Trim` e NFKC, sem distinção de caixa) são 403 `caller-context-missing` sem chamar o Sentomaru |
| `externalTokenBindingHash` | seção 6; omitido (não nulo) quando não há |

Credencial: `Authorization: Bearer <token de workload>`, só para o `baseAddress` configurado, nunca seguindo redirecionamento, nunca em log, envelope, exceção ou resposta ao app.

## 4. Decisão (falha fechada)

| Situação | Resultado |
|---|---|
| Sem `Signature-Input` ou `Signature` (ausentes, vazios ou em branco) | 401 `proof-required`, sempre; nenhum modo de falha aberta muda isto. Não chama o Sentomaru |
| Cliente Sentomaru ausente | 503 `integrity-unavailable` |
| `enabled=false` sem `disabledAcknowledged` (config contornada) | 503 `integrity-unavailable` |
| Sentomaru fora (timeout, conexão, 5xx) | recusa com o status e o `code` do cliente (503 `store-unavailable` na rede); `failOpen` só cobre 503 e só em `development` |
| Exceção do cliente | 503 `integrity-unavailable` |
| Credencial de workload recusada (`workload-required/-kind/-scope`) | **portes**: 503 `integrity-unavailable`, log de erro; **.NET**: repassa o 401/403 (divergência declarada) |
| Outros erros do Sentomaru (`proof-invalid`, `installation-suspended`, 4xx) | repassados com status e `code`, mais `attestationReason` quando houver |
| `allow`/`shadow` | executa; com `operationId` e `firstAdmission=false` sem `allowOperationReplay`, 409 `operation-replayed` |
| `challenge` | 401 `challenge-required` com `challengeKind` quando for um identificador bem formado (desconhecido segue cru, malformado é descartado); só `step_up` consulta o gancho do consumidor, e com `operationId` assinado nem isso; `reattest`, `fresh_signals` e desconhecidos nunca |
| `deny`, ação desconhecida ou ausente | 403 com o primeiro `reasonCode`, ou `policy-denied` |
| `observe` | nunca bloqueia; avalia só se houver prova e chamador |

`completionReceipt` passa como campo opaco: nenhum porte o valida, confia ou persiste.

## 5. Configuração (partida recusada)

Em `production` (o padrão; **nunca inferido** de `NODE_ENV`, `APP_ENV`, perfil Spring ou ambiente do processo) a construção falha com **todos** os erros de uma vez se: `failOpen`, `allowAnonymousContext`, `baseAddress` ou `publicBaseUrl` http, `publicBaseUrl` com credencial, nem `publicBaseUrl` nem `knownProxies`, ou `enabled=false` sem `disabledAcknowledged`. Em qualquer ambiente: `timeout`/`enrollmentTimeout` acima de 5 min. Os portes exigem ainda `org`, `app`, `env` (sem caracteres que mudem o caminho), `workloadToken` e `baseAddress`, `environment` ∈ {`development`, `production`}, `knownProxies` só com IPs e prazos positivos (divergências declaradas).

## 6. Ligação de token

`hex(SHA-256("{org}:{app}:{idpIssuer}:{sub}:{tokenIdentifier}"))` em UTF-8, minúsculas; nulo se qualquer parte for vazia ou em branco. `tokenIdentifier` é `sid` ou, na falta, `jti`. O token, `sub` e o identificador nunca vão ao Sentomaru.

## 7. Arquivo de vetores e como muda

`contracts/sdk/server-adapter-vectors-v1.json` (50 decisões, 22 configurações, 30 alvos, 4 ligações de token):

- `base`: escopo e credencial sintéticos. `decisions[]`: `route`, `request`, `principal`, `config`, `evaluate` (o que o Sentomaru responde; ausente = não deve ser chamado), `expect`. `config[]`: `input` e `ok`/`error`. `targets[]`: `config`, `request`, `routeOverride`, `expect`.
- **`expect`** é o que todo porte tem de produzir. É escrito à mão, a partir do .NET e deste contrato.
- **`dotnet`** é o que o .NET **fez**, gravado por `python3 verification/adapters/gen_vectors.py` a partir do teste xUnit (que roda cada caso no adaptador real: o pipeline, o `Validate`, o extrator atrás de um Kestrel de verdade e a ligação de token). Nunca à mão. Em decisões inclui `sent`: o envelope que o .NET enviou ao Sentomaru.
- **`divergence`** (`from`, `kind`, `ref`, `reason`) marca o caso em que `expect` difere de `dotnet`.
- O teste .NET reprova: diferença sem `divergence`; `dotnet` gravado desatualizado; caso sem `evaluate` que chamou o Sentomaru. `gen_vectors.py` reprova ainda divergência obsoleta (o .NET passou a concordar).
- Mudar um `expect` ou um alvo: rode `gen_vectors.py`, comite o arquivo e rode `run_adapters.py`. Os cinco portes leem o arquivo (matriz `verification/sdk/shared-vectors-matrix.json`).
- Limite do oráculo para `targets`: o Kestrel recusa antes do adaptador alguns alvos (o caso conta como recusa); o endereço do par e o TLS não se forjam num socket real, então esses casos montam o `HttpContext` direto.

## 8. Divergências declaradas

Todas as diferenças entre o que os portes produzem (`expect`) e o que o .NET faz, hoje (19). A decisão sobre cada uma é do dono; esta tabela só as registra.

| Caso | Tipo | Referência | Diferença |
|---|---|---|---|
| `decisions/credential-refused-workload-required` | port-differs | docs/devsecops/verificadores-servidor-dossie-revisao-2026-11-18.md 4.1.1 | The port answers 503 integrity-unavailable; the .NET adapter passes the backend credential refusal (401) on to the app. |
| `decisions/credential-refused-workload-scope` | port-differs | docs/devsecops/verificadores-servidor-dossie-revisao-2026-11-18.md 4.1.1 | The port answers 503 integrity-unavailable; the .NET adapter passes the refusal (403 workload-scope) on to the app. |
| `decisions/credential-refused-workload-kind` | port-differs | docs/devsecops/verificadores-servidor-dossie-revisao-2026-11-18.md 4.1.1 | The port answers 503 integrity-unavailable; the .NET adapter passes the refusal (403 workload-kind) on to the app. |
| `decisions/operation-name-invalid` | port-stricter | not in the dossier 4.1 list | The .NET pipeline does not validate the operation name (it sends Bad Op! to Sentomaru); the ports refuse it with 503 integrity-unavailable before any call. |
| `config/environment-unknown` | port-stricter | docs/devsecops/verificadores-servidor-dossie-revisao-2026-11-18.md 4.1.4 | The .NET adapter has no environment option (IHostEnvironment decides); the ports refuse a value other than development/production. |
| `config/known-proxy-not-an-ip` | port-stricter | not in the dossier 4.1 list | The .NET adapter accepts any string in KnownProxies at startup (it never matches a peer); the ports refuse a non-IP entry. |
| `config/timeout-not-positive` | port-stricter | not in the dossier 4.1 list | The .NET Validate accepts zero or negative Timeout (no deadline, up to HttpClient's); the ports refuse it. |
| `config/workload-token-missing` | port-stricter | docs/devsecops/verificadores-servidor-dossie-revisao-2026-11-18.md 4.1.2 | The .NET adapter discovers a missing workload token on the first call; the ports refuse it at startup. |
| `config/base-address-missing` | port-stricter | docs/devsecops/verificadores-servidor-dossie-revisao-2026-11-18.md 4.1.2 | The .NET Validate accepts a missing BaseAddress (the HttpClient registration fails later); the ports refuse it at startup. |
| `config/org-missing` | port-stricter | docs/devsecops/verificadores-servidor-dossie-revisao-2026-11-18.md 4.1.2 | The .NET adapter defaults org/app/env to ebees/exampleapp/prod; the ports require them. |
| `config/scope-path-injection` | port-stricter | not in the dossier 4.1 list (related to .2) | The .NET adapter does not validate the characters of org/app/env before building /v1/{org}/{app}/{env}/...; the ports refuse a scope that could change the path. |
| `targets/backslash-network-path` | port-stricter | docs/devsecops/verificadores-servidor-dossie-revisao-2026-11-18.md 4.1.3 | The .NET adapter normalises the path (PathString encodes the backslash: .../%5Cevil.example/x); the ports refuse with 400 forward-format. |
| `targets/backslash-inside-path` | port-stricter | docs/devsecops/verificadores-servidor-dossie-revisao-2026-11-18.md 4.1.3 | The .NET adapter re-encodes the backslash (a%5Cb); the ports refuse. |
| `targets/bare-percent` | port-stricter | docs/devsecops/verificadores-servidor-dossie-revisao-2026-11-18.md 4.1.3 | The .NET adapter re-encodes a stray percent (a%25zz); the ports refuse. |
| `targets/dot-segment` | port-stricter | docs/devsecops/verificadores-servidor-dossie-revisao-2026-11-18.md 4.1.3 | Kestrel/System.Uri collapses the dot segment (/a/../b becomes /b) before the adapter; the ports refuse. |
| `targets/encoded-dot-segment` | port-stricter | docs/devsecops/verificadores-servidor-dossie-revisao-2026-11-18.md 4.1.3 | Kestrel/System.Uri collapses the encoded dot segment before the adapter; the ports refuse. |
| `targets/raw-bracket-in-query` | port-stricter | docs/devsecops/verificadores-servidor-dossie-revisao-2026-11-18.md 4.1.3 | The .NET adapter passes the raw bracket in the query through; the ports refuse. |
| `targets/forwarded-host-list` | port-stricter | not in the dossier 4.1 list | From a known proxy, repeated X-Forwarded-Host values reach the .NET adapter joined with a comma and become the host of the @target-uri (http://a.example,b.example/a); the ports refuse with 400 forward-format. |
| `targets/host-port-out-of-range` | port-stricter | not in the dossier 4.1 list | The .NET adapter builds http://api.example.com:99999/a from a Host with a port above 65535; the ports refuse with 400 forward-format. |

## 9. Conformidade (`verification/adapters/`)

| Camada | O que prova | Onde |
|---|---|---|
| Oráculo | o arquivo é o que o .NET produz agora | `gen_vectors.py --check`, `ServerAdapterVectorsTests` (roda na suíte `dotnet test` do servidor) |
| Suítes dos portes | decisão, configuração, `@target-uri` e ligação de token de cada porte contra `expect` | `run_adapters.py` roda `npm test`, `gradlew cleanTest build`, `unittest`, `go test` e `phpunit` (Go e PHP em contêiner, como o CI) |
| Fio (Node e Python) | a decisão e o **envelope** de cada caso pelo cliente HTTP real do porte contra o simulador, comparados com `dotnet.sent` | `run_adapters.py` + `mock_sentomaru.py` + `drivers/` |

O simulador (`mock_sentomaru.py`, biblioteca padrão) responde o `evaluate` dos vetores, exige o `Bearer` e registra o que recebeu; **não verifica assinatura**. `run_adapters.py` sai com status diferente de zero se qualquer idioma não passar; `not-run` (ferramenta ausente) nunca conta como passou.

**Não provado por esta camada:** a API real (`proofStatus=valid`), frameworks reais, Java, Go e PHP pelo cliente HTTP real contra o simulador (só as suítes deles), carga, concorrência, `go test -race`, revisão independente. O `throws` dos vetores (cliente que lança) vira, no fio, queda de conexão: 503 `store-unavailable`, como o cliente .NET.

## 10. Versionamento

`v1`. Mudança que altera um `expect`, a lista permitida de cabeçalhos ou uma regra de decisão exige versão nova deste contrato, nota em cada porte e rodada do `run_adapters.py`. Acrescentar caso novo não muda a versão.

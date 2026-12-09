# sentomaru-adapter (Node) — adaptador de servidor

> **Nome provisório, não publicado.** `package.json` tem `"private": true`: `npm publish` recusa. O nome definitivo, o escopo e o registro dependem do dono (Q3 do desenho). Feed privado primeiro (Q2); nenhum registro foi tocado.
> **Versão 0.1.0, paridade parcial com o adaptador .NET 4.21.0** (tabela abaixo). Sem revisão independente: não é "concluído" nem "evidenciado".

## O que este pacote é — e o que não é

**Este pacote não verifica assinatura.** Quem verifica a prova RFC 9421 (assinatura, `Content-Digest`, concessão, nonce, política) é o **servidor Sentomaru**. O pacote monta o envelope da requisição do consumidor, chama `POST /v1/{org}/{app}/{env}/evaluations` com o token de workload e aplica a decisão (falha fechada). É o mesmo papel de `integrations/aspnetcore/`. Não há criptografia própria no caminho de decisão; a única criptografia local é o SHA-256 da ligação de token (`node:crypto`).

Sinais locais continuam `client_observed` e evadíveis; isto não é certificação de segurança do aplicativo nem do aparelho.

Desenho e decisões do dono: `docs/sdk/desenho-verificadores-servidor-2026-11-18.md`.

## Requisitos

- Node `>=20.3`, sem dependências de execução (usa `fetch`, `AbortSignal.any` e `node:crypto`). Express e Fastify **não** são dependências: os adaptadores usam o contrato `req`/`res` e os hooks.
- ESM.

## Uso (Express)

```js
import express from 'express';
import { createSentomaru, protect, relay, captureRawBody } from 'sentomaru-adapter';

const sentomaru = createSentomaru({
  environment: 'production',                 // padrão; nunca lido de NODE_ENV
  baseAddress: 'https://sentomaru.example.com.br',
  publicBaseUrl: 'https://api.example.com.br', // o que o app assina
  org: 'ebees', app: 'exampleapp', env: 'prod',
  workloadToken: process.env.SENTOMARU_WORKLOAD_TOKEN, // do secret store, nunca de arquivo versionado
  getPrincipal: (req) => req.auth,           // claims JÁ validadas pela sua autenticação
  authorizeCaller: async (caller, request) => null, // desafio de inscrição: seu tenant pertence ao usuário?
});

const app = express();
// 1. Repasse (antes de qualquer parser de corpo): POST /integrity/challenges, /integrity/v1/:org/:app/:env/installations e /sessions.
app.use('/integrity', relay(sentomaru));
// 2. O parser guarda os bytes crus (o Content-Digest é sobre eles, não sobre o JSON reparseado).
app.use(express.json({ verify: captureRawBody }));
// 3. A operação vem da rota, nunca do cabeçalho assinado.
app.post('/pedidos', protect(sentomaru, { operation: 'criar-pedido' }), (req, res) => { /* req.sentomaru.* */ });
```

### Corpo cru (risco R2)

O `Content-Digest` cobre os bytes recebidos. Duas formas corretas, ambas testadas com HTTP real em `test/integration.test.js`:

1. `protect`/`relay` **antes** de qualquer parser: leem o stream (até 64 KiB) e guardam em `req.rawBody`. O stream já foi consumido: um parser montado depois não verá o corpo (use a forma 2 se a rota precisa do JSON parseado).
2. Parser antes, com `express.json({ verify: captureRawBody })` (idem `urlencoded`, `raw`).

Parser antes **sem** captura: a rota responde 503 `integrity-unavailable` e registra em Error a instrução acima. Nunca verifica sobre bytes reconstruídos.

### Fastify

```js
import { protectHook } from 'sentomaru-adapter';
// A autenticação do consumidor roda antes (onRequest) e deixa o principal em request.auth/request.user (ou getPrincipal).
fastify.post('/pedidos', { preParsing: protectHook(sentomaru, { operation: 'criar-pedido' }) }, handler);
```

O hook lê o corpo cru do payload, decide e devolve ao Fastify um stream com os mesmos bytes. **Provado só com objetos fakes** (o pacote não depende do Fastify); veja "O que não foi provado".

### Outros frameworks / NestJS

`createSentomaru(...).decide(requisição neutra, rota, { principal })` é o núcleo, sem framework. A requisição neutra: `{ method, url, rawHeaders, remoteAddress, encrypted, body }`, com `url` o request-target **cru** (caminho + query, com o ponto de montagem) e `body` os bytes crus. Um guard NestJS é uma camada fina sobre isso e **não existe ainda**.

## Contrato (server-adapter-v1, S1+S2)

Fonte das regras: `integrations/aspnetcore/` e `contracts/api/gateway-verifier-v1.md`. Casos neutros, que os outros portes devem ler: `contracts/sdk/server-adapter-vectors-v1.json` (50 decisões, 22 configurações, 30 `@target-uri`, ligação de token).

| Situação | Resultado |
|---|---|
| Falta `Signature` ou `Signature-Input` (ou em branco) | 401 `proof-required`, sempre, `failOpen` ou não |
| Sem cliente | 503 `integrity-unavailable` |
| Corpo > 65536 bytes (inclusive chunked) | 413 `body-limit`, Sentomaru não é chamado |
| Sem sujeito/tenant usável (ou `anonymous`/`default`, NFKC) | 403 `caller-context-missing` |
| `@target-uri` inválido | 400 `forward-format`, Sentomaru não é chamado |
| Sentomaru fora (timeout, 5xx, exceção) | 503/status do servidor; nunca `allow` fabricado |
| Credencial do backend recusada (`workload-*`) | **503 `integrity-unavailable`** (ver divergência 1) |
| `allow`/`shadow` | executa; `firstAdmission == false` sem `allowOperationReplay` é 409 `operation-replayed` |
| `challenge` | 401 `challenge-required` + `challengeKind`; `step_up` só executa se `challengeHandler` responder `proceed` e não houver id de operação assinado; `fresh_signals`/`reattest`/desconhecido nunca consultam o gancho |
| `deny`, desconhecido, ausente | 403 com o primeiro `reasonCode` (ou `policy-denied`) |
| `assuranceLevel: 'observe'` | nunca bloqueia; **não protege** (quem omite os cabeçalhos passa) |

Partida (equivalente ao `ValidateOnStart`): `createSentomaru` lança `SentomaruConfigError` (todos os erros de uma vez) se `failOpen`, `allowAnonymousContext`, `baseAddress`/`publicBaseUrl` http, ausência de `publicBaseUrl` e de `knownProxies`, ou `enabled: false` sem `disabledAcknowledged` ocorrerem com `environment: 'production'` (o padrão). Timeout acima de 5 min também.

`@target-uri`: base pública configurada + **caminho e query crus** da requisição (nunca a URL reparseada). Recusa (400 `forward-format`): `//host/x` e `/\host`, absolute-form, espaço, não-ASCII, `\`, `[`, `%` sem hexadecimais, segmentos `.`/`..` (também `%2e`). Sem `publicBaseUrl`, `X-Forwarded-Proto/Host` só valem para pares em `knownProxies`; `Host` precisa ser um host simples.

Liberação do id de operação: admitido pela primeira vez e a resposta termina em 5xx → `release` (melhor esforço, 5 s), para o retry do app não receber 409.

### Divergências deliberadas do adaptador .NET 4.21.0

1. **Credencial do backend recusada** (`workload-required/-kind/-scope`): o .NET repassa o 401/403 ao app; aqui vira 503 `integrity-unavailable` com log de erro (o desenho da seção 2.2 prevê isto; um 401 vindo da credencial deste backend pode ser lido pelo app como "deslogar"). O vetor `credential-refused-*` marca o caso.
2. `org`, `app` e `env` são **obrigatórios** (o .NET tem padrões `ebees/exampleapp/prod`).
3. `workloadToken` ausente falha na partida (o .NET só descobre na primeira chamada).
4. Recusas no `@target-uri` mais estritas (lista acima): o .NET normaliza com `System.Uri`; aqui a forma assinada é a única aceita.
5. Redirecionamento do Sentomaru é recusado (o token de workload nunca segue um `Location`).
6. Respostas de inscrição/renovação/desafio só deixam passar os campos do contrato (como o DTO .NET), e o `completionReceipt` da avaliação passa como veio, sem validação (Q6).

### Paridade com o .NET 4.21.0

| Grupo | Estado |
|---|---|
| Núcleo de decisão, falha fechada, validação de partida, `environment` explícito | feito |
| Envelope, `@target-uri` seguro, `KnownProxies`, corpo cru 64 KiB | feito |
| Ligação de token (E-06), id de operação/replay, step-up, `observe` | feito |
| Repasse: desafio, inscrição, renovação | feito (`relay`) |
| `completionReceipt` | só repassado (Q6); sem `verifyReceipt` |
| `OperationRules`, mensagem ao usuário, heartbeat, fraude, web, offline, reatestação, chaves transacionais | **fora desta onda** (Q5; S6) |
| Guard NestJS | não existe |

## Lugar declarado (`x-sentomaru-location`, #507)

Quando o app manda `x-sentomaru-location`, o adaptador o repassa à avaliação **como chegou**: sem validar, sem normalizar e sem
reescrever, para que um valor coberto pela assinatura (opcional, `Signature-Input`) continue conferindo no servidor. Sem o cabeçalho,
nada é inventado. Valor malformado também passa: quem decide é o servidor. O valor nunca vai ao log do adaptador. A coordenada é
declarada pelo app e não é prova de lugar, assinada ou não (`contracts/policy/geo-condition-v1.md`). Teste: `test/integration.test.js`.

## Métrica local de recusas

Cada decisão chama o gancho de métrica uma vez com rótulos fechados: operação (da rota), resultado (`refused` ou o motivo de seguir), status e, **só na recusa**, o código da recusa (`code: null` quando segue). O código é um dos que o adaptador emite ou que o servidor documenta para a avaliação (`DECISION_CODES`); qualquer outro, inclusive um `reasonCode` de política, vira `other`. O evento nunca leva sujeito, tenant, token, caminho nem corpo, e uma falha no gancho nunca muda a decisão.

**A contagem é local:** fica no processo do seu servidor, e nada é enviado ao Sentomaru.

```js
import { createSentomaru } from 'sentomaru-adapter';

const refusals = new Map(); // ou um Counter do prom-client com os rótulos operation, status e code
const sentomaru = createSentomaru({
  // ...a configuração de "Uso"
  onDecision: ({ operation, status, code }) => {
    if (code === null) return;                 // seguiu: não é recusa
    const key = `${operation}|${status}|${code}`;
    refusals.set(key, (refusals.get(key) ?? 0) + 1);
  },
});
```

Uma alta de `proof-required` quer dizer chamadas que chegam **sem a assinatura do app** (sem `Signature`/`Signature-Input`): um script, um agente de IA ou outro cliente chamando a sua API sem passar pelo aplicativo. Junto com `proof-invalid` (assinatura que o Sentomaru recusou), é o primeiro sinal para investigar quem está chamando a rota.

## Testes

```bash
cd integrations/node && npm test      # node --test, sem dependências
```

| Camada | O que prova | Arquivo |
|---|---|---|
| A. Envelope | URI, corpo e cabeçalhos dos 43 vetores positivos do SDK saem como assinados e a **assinatura ECDSA P-256 confere** sobre a base RFC 9421 reconstruída só do envelope; um byte trocado quebra | `test/envelope.test.js` |
| B. Decisão | 50 casos da tabela acima, sem vazar `Authorization`/`Cookie`/token/sujeito em log nem no envelope | `test/vectors.test.js` |
| C. Configuração | 22 casos; `NODE_ENV` não muda nada | `test/vectors.test.js` |
| E. Negativos | `@target-uri` hostil, proxy não confiável, sinais duplicados, 65537 bytes, chunked | `test/vectors.test.js`, `test/integration.test.js` |
| Cliente HTTP | Bearer, caminho com escopo, timeout, redirecionamento, mapa de erros, resposta fora do contrato | `test/client.test.js` |
| Ponta a ponta local | `node:http` -> adaptador -> Sentomaru falso (stdlib) | `test/integration.test.js` |

### O que não foi provado

- **Contra a API real do Sentomaru** (camada D do desenho): não há `proofStatus=valid` obtido de uma API de verdade. O que existe é a assinatura verificada localmente sobre o envelope (camada A) e um Sentomaru falso.
- **Contra Express e Fastify reais**: os testes usam o mesmo contrato `req`/`res` sobre `node:http` e objetos fakes; sem `express`/`fastify` como dependência de teste (cadeia de suprimentos). Um `body-parser` real com `verify` é o caso a validar na primeira integração.
- **Paridade com o .NET**: os vetores foram escritos a mão a partir do código .NET e do desenho, não gerados dele, e nenhum teste .NET os lê (S0 do desenho em aberto; a matriz `verification/sdk/shared-vectors-matrix.json` declara a dívida).
- Carga, pool de conexões, WebSocket, HTTP/2 sem proxy, `Transfer-Encoding` exótico.
- Sem revisão independente.

## Shield Web: presença transacional, recibo e DBSC (Plano 46 / W-B02, w191)

`createWebShieldClient` chama, além de `web/csp-reports`, `web/evaluations`, `web/session-keys`, `web/session-nonces`, `web/session-proofs` e
`fraud/evaluate`, as rotas de presença (`createPresenceRegistrationChallenge`, `registerPresenceCredential`, `getPresenceCredentialStatus`,
`revokePresenceCredentials`, `createPresenceChallenge`) e de DBSC (`issueDbscChallenge`, `registerDbscSession`, `deleteDbscSession`,
`refreshDbscSession`), com a mesma recusa local de formato (`{ ok: false, status: 400, code: 'web-presence-format' }`, nada enviado) e a mesma
conferência da resposta (`502 invalid-response`) do `Sentomaru.AspNetCore`. As rotas de presença respondem `404 web-presence-off` enquanto a
flag do servidor está desligada.

- `buildPresenceAssertion` monta o membro `presence` (ou `null` se o servidor o recusaria) e `evaluateWebPolicy(op, signals, { presence })` o
  envia como contrato v2. `presencePayloadDigest` é o SHA-256 base64url dos bytes que o backend executa.
- `verifyPresenceReceipt(receipt, pemOrLookup)` confere offline o recibo de presença com a chave pública do Trust publicada (`node:crypto`,
  ECDSA P-256, IEEE P1363). Prova a emissão pelo servidor, não a validade no tempo nem a operação: use `presenceReceiptMatches` e a sua janela
  sobre `verifiedAt`. É a única verificação de assinatura do pacote; a requisição continua verificada pelo servidor.
- `dbscWebSignals(refresh)` leva os dois sinais DBSC da renovação ao `webSignals` do Fraud v1.3 (`reportWebLoginFraud({ dbscRefresh })`);
  `UNKNOWN` fica de fora.
- A resposta da avaliação segue a regra do .NET: a consultiva (`advisory: true`, `mode: "shadow"`) vale sempre; a imposta (`advisory: false`,
  `mode: "enforce"`, `recommendation: "challenge"`, `challengeKind: "step_up"`) só na chamada v2; outro 2xx é `outcome: 'invalid_response'`
  (status 502, sem resposta repassada). Antes de w191 o porte lia `enforced`/`isEnforced`, que o servidor não envia.

Vetores: `contracts/web/web-presence-receipt-vectors-v1.json`, `web-presence-vectors-v1.json` e `web-presence-sdk-vectors-v1.json`, em
`test/web-presence-parity.test.js`. Matriz de paridade com os outros portes: `docs/web/PARIDADE_ADAPTADORES_WEB_2026-12-08.md`.

## Anti-ATO web (Plano 46 / W-B11 + W-B12 + W-B14, #608)

`reportWebLoginFraud({ ..., antiAtoSignals })` manda os membros Anti-ATO do contrato do Fraud v1.2 (`leakedCredentialHit`, `ja4Automation`, `ja4Fingerprint`, `asnDatacenterOrTor`, `cdpAutomation`), filtrados por `antiAtoWebSignals` (nulo fica fora, nunca vira `false`; JA4 fora do formato é descartado). `leakedCredentialSignal(resultado)` só declara quando a consulta k-anônima terminou (fail-open). `edgeWebSignals(req.headers, { trustEdgeHeaders, sharedSecret, trustedProviders, datacenterOrTorAsns })` lê os cabeçalhos `X-Sentomaru-Edge-*` dos conectores de `integrations/edge/*` só com `trustEdgeHeaders: true`, `x-sentomaru-edge-auth` igual a `sharedSecret` (o segredo do conector; sem segredo válido não lê nada) e provedor listado (`cloudflare`, `aws-cloudfront`, `fastly-compute`, `envoy`, `nginx`; `cloudfront` e `fastly` são apelidos) (padrão desligado: sem a borda, o cliente forja os cabeçalhos); ASN fora da lista do integrador não declara nada. No servidor os códigos têm 0 ponto. Mesmo comportamento do .NET (`WithAntiAtoSignals`, `WithLeakedCredentialCheck`, `WithEdgeSignals`, 4.36.0). Os casos neutros de `contracts/sdk/web-anti-ato-vectors-v1.json` (`test/anti-ato-vectors.test.js`) são os mesmos que os portes Python, Go, Java e PHP e o adaptador .NET leem (#635). `edgeAsn(req.headers, { sendAsn, sharedSecret })` (w191, Plano 46 / W-B12; `sendAsn` desligado por padrão) lê o `x-sentomaru-edge-asn` da borda confiável (mesma prova `x-sentomaru-edge-auth` e um provedor carimbado) e `evaluateWebPolicy(op, sinais, { asn })` o manda como membro `asn` **só** num cliente com `acceptEnforce` (contrato v2); o servidor, com `SENTOMARU_WEB_ASN_MATCH` ligada e fora de produção, responde `asnDatacenter.serverMatched` (casamento na lista dele de um ASN declarado, nunca verificação). Casos `webEvaluationAsn` do mesmo arquivo de vetores, lidos também pelo `WebEvaluationAsnAdapterTests` do .NET.


## Guardrail de LLM/MCP (Plano 46 / W-B17, só SDK)

Porte do `SentomaruLlmGuardrailEngine` do adaptador .NET (`integrations/aspnetcore/SentomaruLlmGuardrails.cs`), para o backend que chama um LLM ou uma ferramenta MCP externa. Sem dependência nova e sem rede.

```js
import { inspectLlmText, inspectLlmJson, evaluateMcpToolCall } from 'sentomaru-adapter';

const texto = inspectLlmText(req.body.pergunta);                 // observa: allowed sempre true
const corpo = inspectLlmJson(rawBodyText, { enforce: true });     // recusa injeção suspeita e JSON fundo ou grande demais
const mcp = evaluateMcpToolCall('buscar_pedido', rawArgsText, ['buscar_pedido']); // enforce = true por padrão
if (!mcp.allowed) return res.status(422).json({ codes: mcp.findings }); // só os códigos, nunca o texto
await chamarLlm(corpo.redactedText);
```

O resultado é `{ allowed, promptInjectionSuspected, findings, redactedText }`, com os mesmos códigos do .NET (`prompt_injection_suspected`, `pii_email_redacted`, `pii_cpf_redacted`, `pii_cpf_shape_redacted`, `pii_cnpj_redacted`, `pii_cnpj_shape_redacted`, `pii_pan_redacted`, `json_too_deep`, `json_too_large`, `mcp_tool_not_allowed`). No JSON, o nome das propriedades é conferido contra injeção mas não é mascarado; número JSON de 11 a 19 dígitos com CPF, CNPJ ou cartão vira texto mascarado; acima de 32 níveis (`json_too_deep`) ou de 10000 textos (`json_too_large`) a resposta é recusa com `redactedText` vazio. `LLM_GUARDRAIL_LIMITS` expõe os dois limites.

**Limites, sem rodeio:** é lista de padrões, não modelo nem detector. Não pega injeção reescrita, indireta (num documento ou página que o LLM lê), codificada, partida em campos ou em outro idioma. Só mascara CPF, CNPJ, e-mail e cartão (este só com Luhn válido); todo número no formato de CPF ou CNPJ é mascarado e o dígito verificador só escolhe o achado (`pii_cpf_redacted` ou `pii_cpf_shape_redacted`, o mesmo para CNPJ). Nome, endereço, telefone e dado pessoal em texto livre passam. Resultado limpo quer dizer "nenhum padrão da lista", nunca "seguro". Não é sinal do Sentomaru, não entra no Nível de Garantia e nada chama o servidor: roda só no backend do integrador.

**Paridade com o .NET:** os casos neutros de `contracts/sdk/llm-guardrail-vectors-v1.json` foram gerados executando o motor .NET; o teste .NET (`SentomaruLlmGuardrailTests`), este porte (`test/llm-guardrails.test.js`) e o porte Python os leem, e qualquer divergência falha o teste. Divergências deliberadas:

- `inspectLlmJson` e `evaluateMcpToolCall` recebem o **texto** JSON (preferível: o leitor próprio do porte preserva os dígitos de números grandes, que o `JSON.parse` arredonda acima de 2^53) ou um valor já lido. Texto que não é JSON lança `SyntaxError`, e o leitor recusa aninhamento acima de 512 níveis; o .NET recebe um documento já lido (o `JsonDocument` padrão do chamador para em 64 níveis).
- Em JavaScript `\b` e `\d` só entendem ASCII; no .NET são Unicode. Dígito de outra escrita (por exemplo `١٢٣`) ou palavra com letra acentuada colada ao padrão pode dar resultado diferente. Os vetores só têm casos em que os três concordam.
- Chave JSON repetida: vale o último valor, na posição da primeira.

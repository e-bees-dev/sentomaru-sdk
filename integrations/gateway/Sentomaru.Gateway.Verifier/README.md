# Sentomaru.Gateway.Verifier

Serviço verificador que o gateway chama antes do upstream (contrato
the Sentomaru gateway verifier contract, esquema the Sentomaru gateway verifier config contract). Versão 0.1.0,
não publicado. Exemplo Envoy em `../envoy/`.

```text
Sentomaru.Gateway.Verifier --config /etc/sentomaru/verifier.json   # ou SENTOMARU_VERIFIER_CONFIG
```

Configuração inválida: o host não sobe, imprime todos os erros e sai com 2 (contrato, seção 9).

## Arquivos

| Arquivo | O que faz |
|---|---|
| `Program.cs` | entrada; lê a configuração, sai com 2 se inválida |
| `VerifierConfig.cs` | leitura estrita e validação de partida |
| `VerifierApp.cs` | host: tabela de rotas, núcleo `SentomaruEvaluationPipeline`, respostas, ouvinte de gestão |
| `RouteTable.cs` | tabela exata de rotas e isentas (C1) |
| `TrustedHeaderCallerResolver.cs` | chamador `trusted-header` |
| `JwtCallerSettings.cs`, `JwksSource.cs`, `JwtCallerValidator.cs` | chamador `jwt`: configuração, JWKS fixo com cache e renovação limitada, validação do token (contrato, seção 11) |
| `WorkloadTokenHandler.cs` | `Bearer` de workload lido do `workloadTokenFile` |
| `VerifierMetrics.cs` | contadores com rótulos fechados (`/metrics` só na `managementPort`) |
| `GatewayContextRateLimiter.cs` | limite de contexto por rota (`rateLimit`, Plano 46 / W-B10), janela deslizante em memória |

## Credencial

Use uma credencial `gateway-verifier` só deste verificador (contrato, seção 4): um único escopo, nunca observadora,
aceita só em `POST /v1/{org}/{app}/{env}/evaluations`. Ela não inscreve, não revoga instalação nem grant, e em qualquer
outra rota de workload a API responde 403 `workload-kind`. Criação e rotação do token são feitas pela operação do Sentomaru. Uma
credencial `consumer` já implantada continua funcionando. Credencial recusada (`workload-required`, `workload-kind`,
`workload-scope`): 503 `integrity-unavailable` com log Error.

## Chamador

- `trusted-header`: o gateway autentica e injeta `sentomaru-caller-subject`/`-tenant`; exige
  `verifierReachableOnlyFromGateway: true`.
- `jwt`: o verificador valida o `Authorization: Bearer` do usuário contra o JWKS da configuração (URL https fixa ou
  chaves públicas inline; nunca `iss`, `jku`, `x5u`, `jwk` ou `x5c` do token), com `alg` só da lista assimétrica
  configurada (`none` e `HS*` nunca), `iss`, `aud` e `exp` obrigatórios, `nbf`/`iat` respeitados, tolerância de relógio
  de 0 a 120 s, `typ` conferido só com `requiredTyp` (opcional), e subject/tenant pelas claims configuradas (ASCII
  visível, até 512 caracteres). Token ausente ou inválido: 401 `authentication-required` com
  `WWW-Authenticate: Bearer error="invalid_token"`; token válido sem subject/tenant utilizável: 403
  `caller-context-missing`; JWKS indisponível: 503 `integrity-unavailable` (fail-closed). O JWKS é buscado na partida
  (prazo de 3 s, sem bloquear) e o `/health` só fica pronto com um conjunto utilizável. Sem dependência nova:
  `System.Security.Cryptography`.

```json
"caller": {
  "mode": "jwt",
  "jwks": { "url": "https://login.example.com.br/.well-known/jwks.json" },
  "algorithms": ["RS256", "ES256"],
  "issuer": "https://login.example.com.br",
  "audience": "api-pedidos",
  "clockSkewSeconds": 30,
  "unknownKidRefreshSeconds": 60,
  "subjectClaims": ["sub"],
  "tenantClaims": ["tenant"],
  "requiredTyp": "at+jwt"
}
```

## Limite de contexto por rota (W-B10)

Desligado por padrão. Numa rota, `"rateLimit": {"limit": 30, "windowSeconds": 60, "mode": "observe"}` conta por
tenant + subject do chamador e operação, antes de chamar o Sentomaru. `observe` só mede
(`sentomaru_verifier_rate_limit_total`); `enforce` responde 429 `rate-limited` com `Retry-After`. `enforce` em rota
`observe` não sobe. Para as violações chegarem ao Threat, `sentomaru.rateLimitTokenFile` aponta para o arquivo do
token `consumer` do escopo (#607, opção b): só o envio a `gateway/rate-limit-events` o usa; as
avaliações seguem com o token `gateway-verifier`. Sem ele, as violações ficam só no `/metrics`. Detalhes: contrato, seção 12.

## Assinatura Web Bot Auth (#634, Plano 46 / W-B16)

Uma requisição cujo `Signature-Input` tem **todos** os membros com `tag="web-bot-auth"` traz a assinatura de um
agente (RFC 9421, sobre `@authority` e `signature-agent`), não uma prova de app. O verificador não a confere (a
credencial `gateway-verifier` só alcança `…/evaluations`, e agente nunca é app). Em `enforce`, responde 401
`bot-auth-not-app-proof` sem olhar o chamador e sem chamar o Sentomaru, e a requisição nunca passa. Em `observe`, tira
`Signature-Input` e `Signature` da **própria** visão da requisição e responde como a uma requisição sem prova (200
observado). Rota isenta não chega ao verificador e passa sem mudança. O upstream recebe `Signature-Agent`,
`Signature-Input` e `Signature` intactos e os repassa no membro `botAuth` de `POST …/web/evaluations`
(`SentomaruWeb.WithBotAuth`), onde o **servidor** confere a assinatura e guarda o resultado verificado. Requisição que
mistura membro de bot com outro membro não é
classificada. Contador `sentomaru_verifier_web_bot_auth_total{mode}`.

## Testes

`GatewayVerifierHostTests.cs` (host, `trusted-header`, matriz atributo × verificador),
`GatewayVerifierHostTests.Jwt.cs` (modo `jwt`, regras I6), `GatewayVerifierHostTests.RateLimit.cs` (limite de contexto), `GatewayVerifierHostTests.WebBotAuth.cs` (assinatura de agente), `GatewayParityTests.cs` e `GatewayParityTests.Envoy.cs`
(vetores), the vendor's run gateway check (gate Envoy com a API real).

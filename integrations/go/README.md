# Verificador de servidor Go (nome PROVISÓRIO)

> **Nome provisório, não publicado.** O módulo se chama `sentomaru.invalid/verifier-prov`: o domínio `.invalid` não resolve, então nenhum `go get` ou proxy de módulos alcança este código por engano, e o sufixo `-prov` marca o nome como provisório. O caminho definitivo do módulo depende de decisão do proprietário do produto (Q3 do desenho) e muda o `module` do `go.mod` e os `import` dos consumidores. Nenhuma tag foi criada e nada foi enviado a registro.
> **Versão 0.1.0, paridade parcial com o adaptador .NET 4.21.0** (tabela abaixo), mesma de `integrations/node/` e `integrations/java/`. Sem revisão independente: não é "concluído" nem "evidenciado".

## O que este pacote é — e o que não é

**Este pacote não verifica assinatura.** Quem verifica a prova RFC 9421 (assinatura, `Content-Digest`, concessão, nonce, política) é o **servidor Sentomaru**. O pacote monta o envelope da requisição do consumidor, chama `POST /v1/{org}/{app}/{env}/evaluations` com o token de workload e aplica a decisão, **falhando fechado**. É o mesmo papel de `integrations/aspnetcore/`. A única criptografia local é o SHA-256 da ligação de token (biblioteca padrão).

Sinais locais continuam `client_observed` e evadíveis; isto não é certificação de segurança do aplicativo nem do aparelho.

Desenho: `docs/sdk/desenho-verificadores-servidor-2026-11-18.md` (seção 10 é deste porte).

## Requisitos

- Go `>= 1.22`. **Biblioteca padrão mais uma dependência**: `golang.org/x/text` (só o pacote `unicode/norm`, para NFKC), em versão exata no `go.mod` (`v0.21.0`) e com `go.sum`; sem `vendor`. O CI confere que o `go.mod` tem exatamente esse `require` (sem `replace`, `exclude` nem `toolchain`), que o `go.sum` só tem essa versão e que nenhum outro import externo entrou; baixa o módulo com `go mod verify` (`GOFLAGS=-mod=readonly`, sem `GONOSUMDB`, `GOPRIVATE` nem `GOINSECURE`) e roda os testes sem rede (`GOPROXY=off`, `--network none`) a partir desse cache.
- Middleware `net/http`. Quem usa chi, gin ou echo monta o mesmo `func(http.Handler) http.Handler` (chi e o `net/http` puro aceitam direto; gin e echo têm adaptadores de `http.Handler`).

## Uso

```go
import sentomaru "sentomaru.invalid/verifier-prov" // provisório

v, err := sentomaru.New(sentomaru.Config{
    Environment:   sentomaru.EnvironmentProduction,   // padrão; nunca lido do ambiente do processo
    BaseAddress:   "https://sentomaru.example.com.br",
    PublicBaseURL: "https://api.example.com.br",       // o que o app assina
    Org: "exemplo", App: "app", Env: "prod",
    WorkloadToken: os.Getenv("SENTOMARU_WORKLOAD_TOKEN"), // do secret store, nunca de arquivo versionado
    // Claims JÁ validadas pela autenticação do SEU serviço:
    PrincipalFunc: func(r *http.Request) sentomaru.Principal { return claimsOf(r) },
    // Desafio de inscrição: o tenant pertence ao usuário?
    AuthorizeCaller: func(ctx context.Context, c sentomaru.Caller, r *sentomaru.Request) *sentomaru.Denial { return nil },
})
if err != nil {
    log.Fatal(err) // *ConfigError: a aplicação não sobe
}

mux := http.NewServeMux()
// 1. Repasse: POST /integrity/challenges, /integrity/v1/{org}/{app}/{env}/installations e /sessions.
mux.Handle("/integrity/", http.StripPrefix("/integrity", v.RelayHandler()))
// 2. A operação vem da rota, nunca do cabeçalho assinado. O handler lê o corpo normalmente.
protect := v.Protect(sentomaru.Route{Operation: "criar-pedido"})
mux.Handle("POST /pedidos", protect(http.HandlerFunc(criarPedido)))
// Dentro do handler: d, ok := sentomaru.DecisionFromContext(r.Context())
```

**Uma rota sem `Protect` não é protegida.** O pacote não adivinha o que proteger (igual ao .NET).

O `Protect` lê o corpo cru até 64 KiB (65537 bytes lidos no máximo, inclusive chunked; `Content-Length` acima do limite recusa sem ler) e devolve ao handler **os mesmos bytes** em `r.Body`. O alvo da assinatura é `r.RequestURI` (como chegou), nunca `r.URL` reconstruído.

### Campos da configuração, em Go e nos nomes neutros

O valor zero de todo campo de segurança é o seguro: produção, ligado, sem falha aberta, sem chamador anônimo. As mensagens de erro de partida usam os nomes neutros do contrato (iguais às do porte Node e dos vetores).

| Go | Nome neutro | Observação |
|---|---|---|
| `Environment` | `environment` | `"production"` (padrão e valor vazio) ou `"development"` |
| `Disabled` / `DisabledAcknowledged` | `enabled=false` / `disabledAcknowledged` | `Disabled` fora de `development` exige o reconhecimento; o reconhecido é registrado em Error |
| `FailOpen`, `AllowAnonymousContext` | `failOpen`, `allowAnonymousContext` | só `development`; recusados na partida em produção |
| `BaseAddress`, `PublicBaseURL`, `KnownProxies` | `baseAddress`, `publicBaseUrl`, `knownProxies` | https fora de `development`; uma de `PublicBaseURL` ou `KnownProxies` é obrigatória |
| `Timeout`, `EnrollmentTimeout` | `timeoutMs`, `enrollmentTimeoutMs` | padrão 2 s e 10 s; **zero é "padrão" e negativo é inválido** (nos vetores, `timeoutMs: 0` vira negativo); teto de 5 min; a inscrição nunca tem menos tempo que a avaliação |
| `SubjectClaims`, `TenantClaims`, `ContextResolver` | idem | padrão: sujeito `sub`; tenant `tenant`, `tenant_id` |
| `TokenBindingIDPIssuer` | `tokenBindingIdpIssuer` | liga o hash E-06 (`sub` e `sid`, senão `jti`, do principal) |
| `ChallengeHandler`, `OnDecision`, `HTTPClient`, `Logger` | — | gancho de `step_up`, métrica de rótulos fechados, transporte, registros |

## Contrato (server-adapter-v1, S1+S2)

Fonte das regras: `integrations/aspnetcore/` e `contracts/api/gateway-verifier-v1.md`. Casos neutros lidos por este porte: `contracts/sdk/server-adapter-vectors-v1.json` (50 decisões, 22 configurações, 30 `@target-uri`, ligação de token).

| Situação | Resultado |
|---|---|
| Falta `Signature` ou `Signature-Input` (ou em branco) | 401 `proof-required`, sempre, `FailOpen` ou não |
| Sem cliente | 503 `integrity-unavailable` |
| Corpo > 65536 bytes (inclusive chunked) | 413 `body-limit`, Sentomaru não é chamado |
| Sem sujeito/tenant usável (vazio, `anonymous`, `default`) | 403 `caller-context-missing` |
| `@target-uri` inválido | 400 `forward-format`, Sentomaru não é chamado |
| Sentomaru fora (timeout, 5xx, pânico no cliente) | 503 ou status do servidor; nunca `allow` fabricado |
| Contexto da requisição cancelado durante a avaliação | 503 `integrity-unavailable`; `FailOpen` não vale (não foi queda do Sentomaru) |
| Credencial do backend recusada (`workload-*`) | **503 `integrity-unavailable`** (divergência 1) |
| `allow`/`shadow` | executa; `firstAdmission == false` sem `AllowOperationReplay` é 409 `operation-replayed` |
| `challenge` | 401 `challenge-required` + `challengeKind`; `step_up` só executa se `ChallengeHandler` devolver `ChallengeProceed` e não houver id de operação assinado; os outros tipos nunca consultam o gancho |
| `deny`, desconhecido, ausente | 403 com o primeiro `reasonCodes` (ou `policy-denied`) |
| `AssuranceLevel: "observe"` | nunca bloqueia; **não protege** (quem omite os cabeçalhos passa) |

**Partida.** `New` devolve `*ConfigError` (todos os erros de uma vez) e não constrói cliente; `MustNew` entra em pânico. Com `Environment: "production"` (o padrão): `FailOpen`, `AllowAnonymousContext`, `BaseAddress`/`PublicBaseURL` em http, ausência de `PublicBaseURL` e de `KnownProxies`, `Disabled` sem `DisabledAcknowledged`, timeout acima de 5 min, `environment` desconhecido e escopo `org/app/env` inválido impedem a partida. O ambiente do processo (`GO_ENV`, `APP_ENV`, `GIN_MODE`...) não muda nada: há teste.

**`@target-uri`.** Base pública configurada (ou a da rota) + **caminho e query crus**. Recusa (400 `forward-format`): `//host/x` e `/\host`, absolute-form, espaço, não-ASCII, `\`, `[`, `%` sem hexadecimais, segmentos `.`/`..` (também `%2e`). Sem `PublicBaseURL`, `X-Forwarded-Proto/Host` só valem para pares em `KnownProxies`; `Host` precisa ser um host simples (porta até 65535).

**Liberação do id de operação.** Admitido pela primeira vez e a resposta termina em 5xx, ou o handler entra em pânico: `ReleaseOperation` (melhor esforço, 5 s, contexto separado do da requisição), para o retry do app não receber 409.

### Divergências deliberadas do adaptador .NET 4.21.0

As quatro primeiras são as do porte Node e do Java (vetores marcados `DIVERGENCE`):

1. **Credencial do backend recusada** (`workload-required/-kind/-scope`): o .NET repassa o 401/403 ao app; aqui vira 503 `integrity-unavailable` com log de erro.
2. `@target-uri` mais estrito (lista acima): o .NET normaliza com `System.Uri`; aqui a forma assinada é a única aceita.
3. `BaseAddress` e `WorkloadToken` obrigatórios com o adaptador ligado, escopo `org/app/env` validado e sem padrões embutidos.
4. `Environment` explícito (padrão `production`), nunca inferido.

Específicas deste porte:

5. **NFKC completo, sem divergência.** A comparação dos nomes reservados (`anonymous`, `default`) faz `trim`, NFKC (`golang.org/x/text/unicode/norm`) e caixa baixa, como o .NET e o servidor. Antes havia uma dobra parcial própria, porque a biblioteca padrão não tem NFKC; foi removida. O vetor `principal-reserved-default-nfkc` e o teste `TestReservedUsesFullNFKC` (negrito matemático, circuladas, sobrescrito modificador, largura total) passam.
6. **Pânico é falha.** Um pânico no cliente de Sentomaru, no gancho de `step_up` ou na métrica é recuperado: o do cliente vira 503 `integrity-unavailable`, o do gancho recusa o desafio, o da métrica não muda a decisão.
7. **Zero de `Timeout` é o padrão** (2 s); só valor negativo é inválido (o `timeoutMs: 0` dos vetores é "não positivo").
8. **Contexto cancelado não abre.** Cancelar a requisição durante a avaliação recusa com 503 e ignora `FailOpen`.
9. `Request.Body == nil` significa "corpo não capturado" (erro de integração, 503 no repasse); use `[]byte{}` para "sem corpo". `ReadRequest` já cuida disso.

### Paridade com o .NET 4.21.0

| Grupo | Estado |
|---|---|
| Núcleo de decisão, falha fechada, validação de partida, `Environment` explícito | feito |
| Envelope, `@target-uri` seguro, `KnownProxies`, corpo cru 64 KiB | feito |
| Ligação de token (E-06), id de operação/replay, step-up, `observe` | feito |
| Repasse: desafio, inscrição, renovação | feito (`RelayHandler`, `Relay`) |
| `completionReceipt` | só repassado como campo opaco (Q6); sem `verifyReceipt` |
| `OperationRules`, mensagem ao usuário, heartbeat, fraude, web, offline, reatestação, chaves transacionais | **fora desta onda** (Q5; S6) |
| Métrica | `OnDecision` com rótulos fechados (operação, resultado, status e, na recusa, código); sem OpenTelemetry nesta entrega |

## Lugar declarado (`x-sentomaru-location`, #507)

Quando o app manda `x-sentomaru-location`, o adaptador o repassa à avaliação **como chegou**: sem validar, sem normalizar e sem
reescrever, para que um valor coberto pela assinatura (opcional, `Signature-Input`) continue conferindo no servidor. Sem o cabeçalho,
nada é inventado. Valor malformado também passa: quem decide é o servidor. O valor nunca vai ao log do adaptador. A coordenada é
declarada pelo app e não é prova de lugar, assinada ou não (`contracts/policy/geo-condition-v1.md`). Teste: `http_test.go`.

## Métrica local de recusas

Cada decisão chama o gancho de métrica uma vez com rótulos fechados: operação (da rota), resultado (`refused` ou o motivo de seguir), status e, **só na recusa**, o código da recusa (`Code` vazio quando segue). O código é um dos que o adaptador emite ou que o servidor documenta para a avaliação (`DecisionCodes`); qualquer outro, inclusive um `reasonCode` de política, vira `other`. O evento nunca leva sujeito, tenant, token, caminho nem corpo, e uma falha no gancho nunca muda a decisão.

**A contagem é local:** fica no processo do seu servidor, e nada é enviado ao Sentomaru.

```go
var (
    mu       sync.Mutex
    refusals = map[[3]string]int{} // ou um CounterVec do Prometheus com os rótulos operation, status e code
)

cfg.OnDecision = func(e sentomaru.DecisionEvent) {
    if e.Code == "" { // a decisão seguiu
        return
    }
    mu.Lock()
    refusals[[3]string{e.Operation, strconv.Itoa(e.Status), e.Code}]++
    mu.Unlock()
}
```

Uma alta de `proof-required` quer dizer chamadas que chegam **sem a assinatura do app** (sem `Signature`/`Signature-Input`): um script, um agente de IA ou outro cliente chamando a sua API sem passar pelo aplicativo. Junto com `proof-invalid` (assinatura que o Sentomaru recusou), é o primeiro sinal para investigar quem está chamando a rota.

## Testes

```bash
cd integrations/go && go vet ./... && go test -count=1 ./...
```

| Camada | O que prova | Arquivo |
|---|---|---|
| A. Envelope | URI, corpo e cabeçalhos dos 43 vetores positivos do SDK saem como assinados e a **assinatura ECDSA P-256 confere** (`crypto/ecdsa`) sobre a base RFC 9421 reconstruída só do envelope; um byte trocado quebra | `envelope_test.go` |
| B. Decisão | 50 casos, sem vazar `Authorization`/`Cookie`/token/sujeito em log nem no envelope | `vectors_test.go` |
| C. Configuração | 22 casos; o ambiente do processo não muda nada | `vectors_test.go` |
| E. Negativos | `@target-uri` hostil (30 casos), proxy não confiável, sinais duplicados, 65537 bytes com `Content-Length` e chunked | `vectors_test.go`, `http_test.go` |
| Cliente HTTP | Bearer, caminho com escopo, timeout, redirecionamento recusado (o segundo servidor não recebe nada), mapa de erros, `Retry-After`, resposta grande ou fora do contrato | `client_test.go` |
| Middleware e repasse | servidor `net/http` real, alvo cru com `%2F` e `%25`, corpo binário idêntico no handler, liberação do id após 5xx e após pânico, mapa de erros do repasse, desafio | `http_test.go`, `relay_test.go` |

O CI (`go-verifier-tests`) roda `gofmt`, `go vet` e `go test` num contêiner Go fixado por digest, sem rede, e confere que `go.mod` não ganhou dependência.

### O que não foi provado

- **Contra a API real do Sentomaru** (camada D do desenho): não há `proofStatus=valid` obtido de uma API de verdade. Há a assinatura verificada localmente sobre o envelope (camada A) e um Sentomaru falso em `httptest`.
- **Contra chi, gin ou echo reais**: só `net/http` puro.
- **Paridade com o .NET**: os vetores foram escritos a mão e nenhum teste .NET os lê (S0 do desenho em aberto).
- **`go test -race`**: passa (Go 1.23.12, `golang:1.23-alpine` com `build-base`, `CGO_ENABLED=1`, 18/11/2026). O job de CI não o roda: a imagem fixada por digest não tem cgo e o job não tem rede. Rodar no CI exigiria outra imagem fixada com gcc; decisão ainda não tomada.
- Carga, pool de conexões, HTTP/2 sem proxy, `Transfer-Encoding` exótico.
- Sem revisão independente.

## Dependência: `golang.org/x/text`

O porte deixou de ser "só biblioteca padrão". A única dependência é `golang.org/x/text/unicode/norm` (NFKC), mantida pelo projeto Go, na versão exata `v0.21.0`, com `go.sum`. Ela existe só para a regra dos nomes reservados; nada mais a usa. Atualizar a versão é mudança deliberada: troca o `require`, o `go.sum` e a lista fechada que o job de CI confere. Dependência nova além dela falha o job.

## Publicação (não decidida)

Nada é publicado. Para o dono decidir antes da fatia S8, e que **não** foi decidido aqui:

- Módulo em subdiretório: a tag de versão precisa do prefixo do diretório (`integrations/go/v0.1.0`) e o caminho do módulo precisa terminar no mesmo subdiretório.
- Repositório privado: quem consome precisa de `GOPRIVATE` e credencial; AWS CodeArtifact não hospeda módulos Go **[conhecimento geral, a confirmar]**.
- Repositório público ou espelho só leitura (Q7 do desenho): decidir quando Go entrar na fila de publicação.

## Shield Web

`WebShieldClient` (`web.go`) chama as mesmas 7 rotas dos clientes .NET e Node: `web/csp-reports`, `web/evaluations`, `web/session-keys` (POST e DELETE), `web/session-nonces`, `web/session-proofs` e `fraud/evaluate`. Sem redirecionamentos e com prazo por chamada; o resultado é consultivo. Não cobre `web/passkey-*`, `web/dbsc/refreshes` nem `web/reauth-checks`. `webDeviceId` é `web-` + 32 hex, igual ao .NET (`contracts/sdk/server-adapter-vectors-v1.json`; o pseudônimo de referência são 43 caracteres base64url, como o `SentomaruWebPseudonym.Derive`). O limitador de contexto é **por processo**.

Leitura da resposta de `web/evaluations` (Plano 46 / W-B02, regra do `Sentomaru.AspNetCore`): a resposta consultiva (`advisory: true`, `mode: "shadow"`, `recommendation` não vazia) vale sempre; a imposta (`advisory: false`, `mode: "enforce"`, `recommendation: "challenge"`, `challengeKind: "step_up"`) só numa chamada v2 (`Sentomaru-Web-Contract: 2`, com `acceptEnforce`); qualquer outro 2xx vira `invalid_response`, status 502, sem resposta, e a resiliência da operação decide `RequiresStepUp`. O servidor não manda campo `enforced`. Funções: `IsAdvisoryAnswer`, `IsEnforcedAnswer`.

### Recibo de presença: conferência offline (Plano 46 / W-B02)

`VerifyPresenceReceipt(receipt, pem)` e `VerifyPresenceReceiptWith(receipt, func(keyID string) string)` conferem o recibo de presença que o servidor emitiu (`sentomaru-web-presence-receipt/2`) com a chave pública do Trust do `keyId` dele (`/.well-known/sentomaru-trust-keys/keys/{keyId}.pub`): ECDSA P-256 com SHA-256, assinatura IEEE P1363 de 64 bytes em base64url canônico, sobre as 12 linhas de `PresenceReceiptMessage`. Só a biblioteca padrão (`crypto/ecdsa`, `crypto/x509`); nunca entra em pânico, devolve `false`. Prova que o Sentomaru emitiu o recibo, não que é recente nem desta operação: compare `VerifiedAt` com a sua janela e use `PresenceReceiptMatches`. A asserção WebAuthn quem confere é o servidor. Provado pelos 19 casos de `contracts/web/web-presence-receipt-vectors-v1.json` (`web_presence_test.go`).

### Anti-ATO e cabeçalhos da borda (#608/#609, porte #635)

Os membros Anti-ATO do contrato do Fraud v1.2 (`leakedCredentialHit`, `ja4Automation`, `ja4Fingerprint`, `asnDatacenterOrTor`, `cdpAutomation`) passam pelo filtro `AntiAtoWebSignals`: nulo ou de outro tipo fica fora (nunca vira `false`) e JA4 fora do formato é descartado. `LeakedCredentialSignal` só declara quando a consulta k-anônima terminou (fail-open: não terminou, nada é declarado). `EdgeWebSignals(r.Header, EdgeSignalOptions{...})` lê os cabeçalhos `X-Sentomaru-Edge-*` dos conectores de `integrations/edge/*` **só** com a chave ligada (padrão desligado: sem a borda, o cliente forja os cabeçalhos), exatamente um `X-Sentomaru-Edge-Auth` igual (tempo fixo) ao segredo do conector (16 a 512 ASCII visível; sem segredo válido não lê nada) e provedor listado (`cloudflare`, `aws-cloudfront`, `fastly-compute`, `envoy`, `nginx`; `cloudfront` e `fastly` são apelidos); cabeçalho repetido ou com vírgula é descartado, e ASN fora da lista do integrador não declara nada (nenhuma lista é baixada). `ReportWebLoginFraudWith(ctx, WebLoginFraudReport{..., ChallengeResult, AntiAtoSignals})` junta o resultado em `webSignals`. No servidor os códigos têm 0 ponto (só observação). Mesmo comportamento do porte Node e do adaptador .NET 4.37.0, provado pelos casos neutros de `contracts/sdk/web-anti-ato-vectors-v1.json` (`web_anti_ato_test.go`).

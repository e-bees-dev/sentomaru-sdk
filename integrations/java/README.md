# Verificador de servidor Java/Spring (nome PROVISÓRIO)

**Estado (18/11/2026):** porte **S1 + S2** do desenho `docs/sdk/desenho-verificadores-servidor-2026-11-18.md` (seção 6.1): núcleo de decisão e repasse de inscrição/renovação. **Não publicado em nenhum registro.** Os nomes `br.com.ebees.sentomaru:sentomaru-core-prov` e `…:sentomaru-spring-boot-starter-prov` são provisórios (sufixo `-prov`; definição de nomes de 18/11/2026, variante (b) da Q3 do desenho); o pacote Java (`br.com.ebees.sentomaru.verifier`) não muda quando o dono registrar os definitivos.

> **Este pacote não verifica assinatura.** Ele extrai a requisição do seu serviço, monta o envelope RFC 9421 (método, URI pública, cabeçalhos da allowlist, corpo em Base64), chama o serviço privado do Sentomaru com um token de workload e traduz o veredito em status HTTP. **A verificação criptográfica é feita pelo servidor Sentomaru.** Nenhuma biblioteca criptográfica entra no caminho de decisão. Não é certificação independente nem prova de que a pessoa agiu.

Paridade declarada: **`server-adapter-v1`, S1+S2, com o adaptador .NET `Sentomaru.AspNetCore` 4.21.0** (tabela abaixo). Versão do porte: `0.1.0` (`gradle.properties`); não acompanha a do .NET.

## Módulos

| Módulo | Conteúdo | Dependência de execução |
|---|---|---|
| `sentomaru-core` | `EnvelopeBuilder` (extrator), `HttpSentomaruClient` (`java.net.http`), `EvaluationPipeline` (tabela de decisão), `TokenBinding`, `SentomaruConfig` (validador de partida), `Relay` (repasse). Sem Spring. | só `jackson-databind` |
| `sentomaru-spring-boot-starter` | auto-configuração, `@SentomaruIntegrity`, filtro de corpo cru, `HandlerInterceptor`, controller de repasse, Micrometer | o Spring Boot 3.x do consumidor (`compileOnly`) |

Alvo: **Spring Boot 3.x sobre Java 17**, Servlet (Spring MVC). WebFlux **não** entra nesta entrega (Q9: fica para depois).

## Uso

```java
@RestController
class PedidoController {
    @PostMapping("/pedidos")
    @SentomaruIntegrity("criar-pedido")   // a operação é a da ROTA, nunca a do cabeçalho assinado
    Pedido criar(@RequestBody NovoPedido p) { ... }
}
```

```yaml
sentomaru:
  environment: production          # padrão. Só "development" aceita failOpen/allowAnonymousContext. NUNCA inferido do perfil Spring.
  base-address: https://sentomaru.example.com.br
  public-base-url: https://api.example.com.br   # base do @target-uri (obrigatória, ou known-proxies, fora de development)
  org: ebees
  app: exampleapp
  env: prod
  workload-token: ${SENTOMARU_WORKLOAD_TOKEN}   # do secret store; nunca de arquivo versionado
  timeout: 2s
  enrollment-timeout: 10s
  enrollment:
    enabled: true                  # liga as rotas de repasse (inscrição, renovação, desafio)
    base-path: /sentomaru
```

**Uma rota sem `@SentomaruIntegrity` não é protegida.** O starter não adivinha o que proteger (igual ao .NET).

### O que o consumidor fornece (SPIs, todos beans opcionais)

| Bean | Para quê | Sem ele |
|---|---|---|
| `SentomaruClaimsProvider` | claims do principal que o SEU Spring Security já autenticou. Padrão: `getUserPrincipal()` e, com Resource Server, os atributos do JWT (`sub`, `tenant`/`tenant_id`, `sid`/`jti`) | rota anotada sem principal responde 403 `caller-context-missing` |
| `CallerResolver` (núcleo) | sujeito/tenant a partir das claims, se o seu JWT guarda isso em outros nomes (`sentomaru.subject-claims`, `tenant-claims` também servem) | claims `sub` e `tenant`/`tenant_id` |
| `ChallengeHandler` (núcleo) | gancho de `step_up`; nunca chamado para `reattest`, para tipo desconhecido, nem com id de operação assinado | todo desafio é 401 |
| `Relay.CallerAuthorizer` (núcleo) | decide se o chamador da sessão pode pedir o desafio de inscrição | o desafio responde 503 (falha fechada) |
| `SentomaruDecisionListener` | métrica própria (o de Micrometer entra sozinho se há `MeterRegistry`) | contadores `sentomaru.decisions` e, na recusa, `sentomaru.refusals` (ver "Métrica local de recusas") |

## Falha fechada (idêntica ao .NET; ver o desenho, seção 2.2)

| Situação | Resultado |
|---|---|
| sem `Signature-Input` ou `Signature` (ou vazios) | 401 `proof-required`, sempre; `failOpen` não muda |
| Sentomaru não configurado / `enabled=false` sem reconhecimento | 503 `integrity-unavailable` |
| corpo > 64 KiB (inclusive chunked) | 413 `body-limit`, sem chamar o Sentomaru |
| sem sujeito/tenant utilizável (vazio, `anonymous`, `default` após NFKC) | 403 `caller-context-missing` |
| `@target-uri` impossível (`//host/x`, `/\host`, caractere sem percent-encoding, dot segment) | 400 `forward-format`, sem chamar o Sentomaru |
| Sentomaru fora (timeout, 5xx, exceção) | 503; nunca um `allow` fabricado |
| `allow`/`shadow` com `firstAdmission=false`, sem `allowOperationReplay` | 409 `operation-replayed` |
| `challenge` | 401 `challenge-required` com `challengeKind` cru; `step_up` só executa se o gancho devolver `PROCEED` |
| `deny`, ação desconhecida ou ausente | 403 com o primeiro `reasonCodes` (ou `policy-denied`) |
| credencial deste backend recusada (`workload-required/-kind/-scope`) | 503 `integrity-unavailable` (**diferença deliberada do .NET**, abaixo) |

**Partida.** A configuração é validada ao criar o contexto: `failOpen` ou `allowAnonymousContext` fora de `development`, `base-address`/`public-base-url` em http, ausência de `public-base-url` e de `known-proxies`, `enabled=false` sem `disabled-acknowledged=true`, timeout acima de 5 min, `environment` desconhecido e escopo inválido **impedem a aplicação de subir**. `server.forward-headers-strategy` ligada sem `public-base-url` também (o container já reescreveu host e esquema).

## Como o envelope fica fiel

* **`@target-uri`**: `public-base-url` + `getRequestURI()` + `getQueryString()` **crus**, nunca `getRequestURL()` nem uma URL reparseada. Sem `public-base-url`, `X-Forwarded-Proto/Host` só valem para um par em `known-proxies`.
* **Corpo cru**: `BodyCaptureFilter` (ordem `HIGHEST_PRECEDENCE + 100`) embrulha a requisição; o primeiro leitor puxa até 65537 bytes e o controller recebe os **mesmos bytes** depois. `ContentCachingRequestWrapper` não serve: só guarda o que o controller já leu.
* **Ordem**: o interceptor roda no `DispatcherServlet`, **depois** de toda a cadeia de filtros (inclusive o Spring Security) e **antes** do controller; por isso vê o principal já autenticado.
* **Sem o filtro na cadeia**, a rota anotada responde 503 (o corpo cru não é garantido); não abre.

## Repasse (S2)

Com `sentomaru.enrollment.enabled=true`: `POST {base}/challenges`, `POST {base}/installations`, `POST {base}/sessions`, `POST {base}/reattestations/challenges` e `POST {base}/reattestations` (reatestação assinada pelo app, D-12b; cada um também com `/{env}` antes; escopo diferente do configurado: 404 `sentomaru-env-unknown`). Mapa de erros do .NET: 400/409/413/422/429 com o código; 401 só `proof-invalid`/`challenge-invalid`; 403 só as recusas de sessão (inclui `installation-suspended`, `reattestation-disabled` e `reattestation-unsupported`); 503 `verifier-unavailable` passa ao app (o desafio não foi consumido; ele pode tentar uma vez mais); outro 4xx é credencial do backend → 502 `sentomaru-integration-error`; 5xx ou Sentomaru fora → 503 `sentomaru-unavailable`; o 429 leva `Retry-After`. **Libere `installations`, `sessions` e `reattestations/**` no seu Spring Security (o envelope assinado é a autorização) e exija sessão em `challenges`.**

## Paridade com o .NET 4.21.0 e diferenças

| Item | Estado |
|---|---|
| núcleo de decisão, falha fechada, replay por `operationId`, `step_up`/`reattest`, Observe, binding de token (E-06), `completionReceipt` repassado como campo opaco | **portado**, provado pelos vetores compartilhados |
| repasse de desafio, inscrição, renovação de concessão, reatestação (desafio e registro) | **portado** |
| chaves transacionais, offline, fraude, web, heartbeat, `OperationRules`, mensagem ao usuário, `verifyReceipt` | **não portados** (Q5/Q6: primeira onda é núcleo + inscrição/renovação) |
| WebFlux, Spring Boot 4 | fora desta entrega |

Liberação do id de operação (paridade com o .NET 4.21.0, J-01f): no starter, o `HandlerInterceptor.afterCompletion` libera o id de operação de **primeira admissão** (`firstAdmission == true`, decisão `verified`) quando o controller lançou exceção não tratada ou a resposta é 5xx, com `POST .../installations/{id}/operations/{operationId}/release`. 2xx e 4xx nunca liberam. Melhor esforço e síncrono, com prazo próprio de 5 s (acrescenta até isso à resposta de erro); uma falha da liberação é registrada e nunca troca a resposta. Fora do starter, use `OperationRelease.releaseIfNeeded(...)` do núcleo. `SentomaruClient` ganhou `releaseOperation` (quem implementa a interface precisa acrescentá-lo).

Diferenças deliberadas (acordadas com o porte Node; registradas em `docs/sdk/desenho-verificadores-servidor-2026-11-18.md`, seção 9):

1. **Credencial do backend recusada** (`workload-required/-kind/-scope`): 503 `integrity-unavailable` com log de erro, não o 401/403 do .NET (um 401 que chega ao app pode ser lido como "deslogar").
2. **`@target-uri` mais estrito**: só aceita request-target de origem com caracteres já em percent-encoding; recusa espaço, não-ASCII, `\`, `[`, dot segments e Host malformado em vez de normalizar.
3. **`baseAddress` e `workloadToken` obrigatórios** com o adaptador ligado; `env`/`org`/`app` validados contra `/` e `..`.
4. **`environment` explícito** no lugar do `IHostEnvironment`.

## Limites conhecidos (não prometidos)

* **`application/x-www-form-urlencoded`**: um filtro que leia parâmetros do formulário antes do wrapper consome o corpo. Corpos assinados do Sentomaru são JSON/binário; rotas de formulário não são suportadas.
* **Filtros do host que leiam o corpo antes** (compressão, `CommonsRequestLoggingFilter`): os bytes não chegam ao Sentomaru, a prova não confere e a rota **recusa** (não abre). Mantenha o filtro de captura na frente.
* **Leitura assíncrona** do corpo (`ReadListener`) não é suportada pelo wrapper.
* **Proxy de balanceador que reescreve o host**: use `public-base-url`.
* A hipótese de mercado (financeiro brasileiro) continua sem dado de cliente (desenho, risco R8).

## Lugar declarado (`x-sentomaru-location`, #507)

Quando o app manda `x-sentomaru-location`, o adaptador o repassa à avaliação **como chegou**: sem validar, sem normalizar e sem
reescrever, para que um valor coberto pela assinatura (opcional, `Signature-Input`) continue conferindo no servidor. Sem o cabeçalho,
nada é inventado. Valor malformado também passa: quem decide é o servidor. O valor nunca vai ao log do adaptador. A coordenada é
declarada pelo app e não é prova de lugar, assinada ou não (`contracts/policy/geo-condition-v1.md`). Teste: `VectorsTest.locationHeaderIsForwardedUnchangedAndNeverLogged`.

## Métrica local de recusas

Cada decisão chama o gancho de métrica uma vez com rótulos fechados: operação (da rota), resultado (`refused` ou o motivo de seguir), status e, **só na recusa**, o código da recusa (`code()` é `null` quando segue). O código é um dos que o adaptador emite ou que o servidor documenta para a avaliação (`DecisionEvent.CODES`); qualquer outro, inclusive um `reasonCode` de política, vira `other`. O evento nunca leva sujeito, tenant, token, caminho nem corpo, e uma falha no gancho nunca muda a decisão.

**A contagem é local:** fica no processo do seu servidor, e nada é enviado ao Sentomaru.

Com Micrometer (há `MeterRegistry` e nenhum `SentomaruDecisionListener` próprio), o starter já conta: `sentomaru.decisions` (`operation`, `outcome`, `status`, como antes) e, a cada recusa, `sentomaru.refusals` (`operation`, `status`, `code`). São dois medidores porque o Prometheus exige o mesmo conjunto de rótulos em todas as séries de um nome. Para contar por conta própria:

```java
@Bean
SentomaruDecisionListener recusasLocais(MeterRegistry registry) {
    return e -> {
        if (e.code() != null) { // null: a decisão seguiu
            registry.counter("minha_api.recusas", "operation", e.operation(), "code", e.code()).increment();
        }
    };
}
```

O construtor de três argumentos de `DecisionEvent` continua (código `null`).

Uma alta de `proof-required` quer dizer chamadas que chegam **sem a assinatura do app** (sem `Signature`/`Signature-Input`): um script, um agente de IA ou outro cliente chamando a sua API sem passar pelo aplicativo. Junto com `proof-invalid` (assinatura que o Sentomaru recusou), é o primeiro sinal para investigar quem está chamando a rota.

## Testes

```bash
integrations/java/gradlew -p integrations/java build
```

O `gradlew` daqui empresta o wrapper de `sdk/android` (mesma distribuição Gradle, fixada por checksum): nenhum jar novo no repositório. Dependências travadas em `gradle.lockfile` por módulo e checksums em `gradle/verification-metadata.xml`; regenerar ao mudar dependência:

```bash
integrations/java/gradlew -p integrations/java --write-verification-metadata sha256 --write-locks build publishAllPublicationsToLocalRepoRepository
```

| Camada do desenho | Onde | O que prova |
|---|---|---|
| A. envelope | `EnvelopeTest` lê `verification/sdk/vectors/sdk-vectors-v1.json` | a requisição do consumidor produz exatamente o `targetUri`, o método e o corpo dos vetores positivos da rota `evaluation` |
| B. decisão | `VectorsTest` lê `contracts/sdk/server-adapter-vectors-v1.json` | cada resposta do Sentomaru vira o status e o corpo certos |
| C. configuração | idem | partida recusada e nenhum caminho abre sozinho  |
| E. `@target-uri` e negativos | idem | `//host/x`, `/\host`, `X-Forwarded-*` de par não confiável, `Authorization`/`Cookie` fora do envelope, sinais duplicados, 65537 bytes  |
| cliente HTTP | `ClientAndRelayTest` (servidor do JDK) | caminho com escopo, `Bearer`, prazo, redirecionamento recusado, resposta grande, `Retry-After` |
| Spring | `StarterMockMvcTest`, `SecurityChainTest`, `StarterRealServerTest`, `StartupValidationTest` | MockMvc, cadeia real do Spring Security com JWT, Tomcat real (corpo chunked binário e caminho cru), partida |
| D. API real | **não feita** (fatia S3c: precisa do gate com a API) | a API aceita o envelope que o porte monta |

Os vetores compartilhados são entregues pela sessão do porte Node (S0); sem o arquivo `contracts/sdk/server-adapter-vectors-v1.json` os testes `VectorsTest` falham dizendo isso.

## Publicação

Nada é publicado. `publishAllPublicationsToLocalRepoRepository` escreve só em `build/local-repo` para conferir o POM (sem BOM do Spring nem dependência do Spring). Registro (CodeArtifact) é a fatia S3e/S8 e depende do dono (Q2/Q3).

## Shield Web

`HttpWebShieldClient` (`sentomaru-core`) chama as mesmas 7 rotas de base dos clientes .NET e Node: `web/csp-reports`, `web/evaluations`, `web/session-keys` (POST e DELETE), `web/session-nonces`, `web/session-proofs` e `fraud/evaluate`. Sem redirecionamentos e com prazo por chamada; o resultado é consultivo. Não cobre `web/passkey-*`, `web/dbsc/refreshes` nem `web/reauth-checks`. `webDeviceId` é `web-` + 32 hex, igual ao .NET (`contracts/sdk/server-adapter-vectors-v1.json`; o pseudônimo de referência são 43 caracteres base64url, como o `SentomaruWebPseudonym.Derive`). O limitador de contexto é **por processo**.

### Presença transacional, recibo e DBSC (Plano 46 / W-B02, w191)

O `HttpWebShieldClient` também chama as rotas de presença (`createPresenceRegistrationChallenge`, `registerPresenceCredential`,
`getPresenceCredentialStatus`, `revokePresenceCredentials`, `createPresenceChallenge`) e de DBSC (`issueDbscChallenge`, `registerDbscSession`,
`deleteDbscSession`, `refreshDbscSession`). Elas devolvem `WebCallResult(status, data, code, reason)`: 400 `web-presence-format` quando o corpo
estava fora do formato e nada foi enviado, 502 `invalid-response` quando a resposta não segue o contrato, como no `Sentomaru.AspNetCore`.

- `WebPresence.buildAssertion` monta o membro `presence` (ou `null`) e `evaluateWebPolicy(op, signals, presence)` o envia como contrato v2.
- `WebPresence.verifyReceipt(receipt, pem)` (ou com `Function<String, String>` por `keyId`) confere offline o recibo de presença com a chave
  pública do Trust publicada, pela JCA do JDK (`SHA256withECDSAinP1363Format`), sem dependência nova. Prova a emissão, não o tempo nem a operação:
  use `WebPresence.receiptMatches` e a sua janela sobre `verifiedAt`. É a única verificação de assinatura do pacote.
- `WebPresence.dbscWebSignals(refresh)` leva os dois sinais DBSC da renovação ao `webSignals` do Fraud v1.3 (`reportWebLoginFraud(…, dbscRefresh)`).
- A resposta da avaliação segue a regra do .NET (`isAdvisoryAnswer`, `isEnforcedAnswer`): outro 2xx é `invalid_response` (502). Antes de w191 o
  porte lia `enforced`/`isEnforced`, que o servidor não envia, e um desafio imposto nunca virava `requiresStepUp`.

Vetores: os três de presença em `contracts/web/`, em `WebPresenceParityTest`. Matriz: `docs/web/PARIDADE_ADAPTADORES_WEB_2026-12-08.md`.

### Anti-ATO e cabeçalhos da borda (#608/#609, porte #635)

Os membros Anti-ATO do contrato do Fraud v1.2 (`leakedCredentialHit`, `ja4Automation`, `ja4Fingerprint`, `asnDatacenterOrTor`, `cdpAutomation`) passam pelo filtro `WebAntiAto.webSignals`: nulo ou de outro tipo fica fora (nunca vira `false`) e JA4 fora do formato é descartado. `WebAntiAto.leakedCredentialSignal` só declara quando a consulta k-anônima terminou (fail-open: não terminou, nada é declarado). `WebAntiAto.edgeWebSignals(name -> Collections.list(request.getHeaders(name)), options)` lê os cabeçalhos `X-Sentomaru-Edge-*` dos conectores de `integrations/edge/*` **só** com a chave ligada (padrão desligado: sem a borda, o cliente forja os cabeçalhos), exatamente um `X-Sentomaru-Edge-Auth` igual (tempo fixo) ao segredo do conector (16 a 512 ASCII visível; sem segredo válido não lê nada) e provedor listado (`cloudflare`, `aws-cloudfront`, `fastly-compute`, `envoy`, `nginx`; `cloudfront` e `fastly` são apelidos); cabeçalho repetido ou com vírgula é descartado, e ASN fora da lista do integrador não declara nada (nenhuma lista é baixada). a sobrecarga `reportWebLoginFraud(..., challengeResult, antiAtoSignals)` junta o resultado em `webSignals`. No servidor os códigos têm 0 ponto (só observação). Mesmo comportamento do porte Node e do adaptador .NET 4.37.0, provado pelos casos neutros de `contracts/sdk/web-anti-ato-vectors-v1.json` (`WebAntiAtoTest`).

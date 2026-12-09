# sentomaru-verifier-prov (Python) — adaptador de servidor

> **Nome provisório, não publicado.** O sufixo `-prov` e o classificador `Private :: Do Not Upload` (o PyPI recusa o upload) marcam isso. O nome definitivo, o registro e a conta de organização ainda não existem; feed privado primeiro, nenhum registro foi tocado.
> **Versão 0.1.0, paridade parcial com o adaptador .NET** (tabela abaixo). Sem revisão independente: não é "concluído" nem "evidenciado".

## O que este pacote é — e o que não é

**Este pacote não verifica assinatura.** Quem verifica a prova RFC 9421 (assinatura, `Content-Digest`, concessão, nonce, política) é o **servidor Sentomaru**. O pacote monta o envelope da requisição do consumidor, chama `POST /v1/{org}/{app}/{env}/evaluations` com o token de workload e aplica a decisão (falha fechada). É o mesmo papel do adaptador ASP.NET Core e dos portes Node e Java/Spring. Não há criptografia própria no caminho de decisão; a única é o SHA-256 da ligação de token (`hashlib`).

Sinais locais continuam `client_observed` e evadíveis; isto não é certificação de segurança do aplicativo nem do aparelho.

## Requisitos

- Python `>=3.10`, **só biblioteca padrão** (`http.client`, `json`, `hashlib`, `ipaddress`, `re`). `dependencies = []`; o job de CI falha se uma dependência entrar.
- Sem Flask, Django, FastAPI ou Starlette como dependência: os adaptadores usam os protocolos WSGI e ASGI.
- Código síncrono no núcleo; o adaptador ASGI roda a decisão em uma thread (`asyncio.to_thread`).

## Uso (WSGI: Flask, Django, Pyramid, Bottle)

```python
from sentomaru_verifier import create_sentomaru
from sentomaru_verifier.wsgi import protect, relay, PRINCIPAL_KEY

sentomaru = create_sentomaru(
    environment="production",                      # padrão; nunca lido de variável de ambiente
    base_address="https://sentomaru.example.com.br",
    public_base_url="https://api.example.com.br",  # o que o app assina
    org="ebees", app="loja", env="prod",
    workload_token=os.environ["SENTOMARU_WORKLOAD_TOKEN"],  # do secret store, nunca de arquivo versionado
    authorize_caller=lambda caller, request: None,          # desafio de inscrição: o tenant pertence ao usuário?
)

# 1. A autenticação do consumidor roda ANTES e deixa as claims já validadas em environ["sentomaru.principal"]
#    (ou configure get_principal=lambda environ: ...). Sem sujeito e tenant usáveis a rota responde 403.
# 2. O repasse (desafio, inscrição, renovação) e a rota protegida envolvem a aplicação:
app = relay(sentomaru, prefix="/integrity")(app)                  # POST /integrity/challenges, .../v1/{org}/{app}/{env}/installations e /sessions
orders = protect(sentomaru, operation="criar-pedido")(orders_app)  # a operação vem da rota, nunca do cabeçalho assinado
```

`protect(...)` recusa com `{code, ...}` e o status da decisão; ao prosseguir chama a aplicação com `environ["sentomaru.decision"]` (um `Decision`) e repõe `wsgi.input` com os mesmos bytes. O id de operação admitido pela primeira vez cuja resposta termina em 5xx é liberado no Sentomaru em segundo plano (melhor esforço, 5 s), para o retry do app não receber 409.

## Uso (ASGI: FastAPI, Starlette, Quart)

```python
from sentomaru_verifier.asgi import protect, relay

app = relay(sentomaru, prefix="/integrity")(app)
orders = protect(sentomaru, operation="criar-pedido")(orders_app)   # claims em scope["sentomaru.principal"] (ou get_principal=lambda scope: ...)
```

Em Starlette/FastAPI monte a sub-aplicação protegida (`Mount`) e deixe a autenticação do consumidor, que preenche `scope["sentomaru.principal"]`, como middleware mais externo. O núcleo sem framework é `sentomaru.decide(Request(...), Route("operacao"), principal)`.

### Corpo cru e request-target (risco central)

O `Content-Digest` cobre os bytes recebidos e o `@target-uri` é o que o app assinou. Os dois saem como chegaram, nunca reconstruídos de um parse:

- **Corpo:** o WSGI lê `wsgi.input` até 64 KiB; o ASGI lê as mensagens `http.request` (inclusive sem `Content-Length`) e as repõe para a aplicação. Acima de 65536 bytes: 413 `body-limit`, o Sentomaru não é chamado. Se o framework já consumiu o corpo antes do middleware, a rota responde 503 `integrity-unavailable` e nunca verifica bytes reconstruídos.
- **Caminho:** o ASGI usa `raw_path` (bytes como chegaram) e `query_string`. O WSGI usa `RAW_URI`/`REQUEST_URI` quando o servidor os fornece (gunicorn, uWSGI, mod_wsgi). **Sem eles (wsgiref, alguns servidores de desenvolvimento) o caminho é reconstruído do `PATH_INFO`, que o servidor já decodificou**: `%2F` e `/` ficam indistinguíveis, e então a prova do app não confere (a requisição é recusada pelo servidor Sentomaru; nunca aceita a mais). Prefira `public_base_url` e um servidor que exponha o request-target.
- **Cabeçalhos duplicados:** servidores WSGI fundem duplicatas (`a, b`) antes do middleware; por isso o descarte de `X-Sentomaru-Signals` repetido só é possível no ASGI.

## Contrato (server-adapter-v1, S1+S2)

Casos neutros, que todos os portes leem: `contracts/sdk/server-adapter-vectors-v1.json` (50 decisões, 22 configurações, 30 `@target-uri`, ligação de token).

| Situação | Resultado |
|---|---|
| Falta `Signature` ou `Signature-Input` (ou em branco) | 401 `proof-required`, sempre, `fail_open` ou não |
| Sem cliente | 503 `integrity-unavailable` |
| Corpo > 65536 bytes (inclusive chunked) | 413 `body-limit`, Sentomaru não é chamado |
| Sem sujeito/tenant usável (ou `anonymous`/`default`, NFKC) | 403 `caller-context-missing` |
| `@target-uri` inválido | 400 `forward-format`, Sentomaru não é chamado |
| Sentomaru fora (timeout, 5xx, exceção) | 503/status do servidor; nunca `allow` fabricado |
| Credencial do backend recusada (`workload-*`) | **503 `integrity-unavailable`** (divergência 1) |
| `allow`/`shadow` | executa; `firstAdmission == false` sem `allow_operation_replay` é 409 `operation-replayed` |
| `challenge` | 401 `challenge-required` + `challengeKind`; `step_up` só executa se `challenge_handler` responder `"proceed"` e não houver id de operação assinado; `fresh_signals`/`reattest`/desconhecido nunca consultam o gancho |
| `deny`, desconhecido, ausente | 403 com o primeiro `reasonCode` (ou `policy-denied`) |
| `assurance_level="observe"` | nunca bloqueia; **não protege** (quem omite os cabeçalhos passa) |

**Partida.** `create_sentomaru(...)` lança `SentomaruConfigError` (todos os erros de uma vez; opções desconhecidas também) se `fail_open`, `allow_anonymous_context`, `base_address`/`public_base_url` http, ausência de `public_base_url` e de `known_proxies`, ou `enabled=False` sem `disabled_acknowledged` ocorrerem com `environment="production"` (o padrão). Timeout acima de 5 min também. As mensagens citam os nomes do contrato (`failOpen`, `baseAddress`...), os mesmos dos vetores. O `environment` **nunca** é inferido de variável de ambiente nem de modo de depuração do framework; esquecer de configurar resulta no modo seguro.

**`@target-uri`.** Base pública configurada + **caminho e query crus** da requisição. Recusa (400 `forward-format`): `//host/x` e `/\host`, absolute-form, espaço, não-ASCII, `\`, `[`, `%` sem hexadecimais, segmentos `.`/`..` (também `%2e`). Sem `public_base_url`, `X-Forwarded-Proto/Host` só valem para pares em `known_proxies`; `Host` precisa ser um host simples.

### Divergências do adaptador .NET (as mesmas do porte Node)

1. **Credencial do backend recusada** (`workload-required/-kind/-scope`): o .NET repassa o 401/403 ao app; aqui vira 503 `integrity-unavailable` com log de erro (um 401 vindo da credencial deste backend pode ser lido pelo app como "deslogar").
2. `org`, `app` e `env` são **obrigatórios**; `workload_token` ausente falha na partida.
3. Recusas no `@target-uri` mais estritas: a forma assinada é a única aceita, nada é normalizado.
4. Redirecionamento do Sentomaru é recusado (o token de workload nunca segue um `Location`).
5. Respostas de inscrição/renovação/desafio só deixam passar os campos do contrato, e o `completionReceipt` da avaliação passa como veio, sem validação.

### Divergências deste porte em relação ao Node

- Claims padrão do chamador: sujeito `sub`; tenant `tenant`, `tenant_id` (configuráveis em `subject_claims`/`tenant_claims`, ou `context_resolver`). Os nomes de claims de um consumidor específico não são padrão aqui.
- Sem cancelamento por chamador (não há `AbortSignal`); o prazo é o `timeout_ms`, aplicado ao total da chamada (conexão, cabeçalhos e corpo), não só a cada leitura de socket.
- Uma conexão HTTP por chamada, sem pool. O prazo `timeout_ms` cobre DNS, TCP, TLS, cabeçalhos e corpo: `getaddrinfo` não é interrompível, então roda em uma thread daemon e a chamada desiste no prazo (a thread presa termina quando o resolvedor responder).

### Paridade com o .NET

| Grupo | Estado |
|---|---|
| Núcleo de decisão, falha fechada, validação de partida, `environment` explícito | feito |
| Envelope, `@target-uri` seguro, `known_proxies`, corpo cru 64 KiB | feito |
| Ligação de token (E-06), id de operação/replay, step-up, `observe` | feito |
| Repasse: desafio, inscrição, renovação | feito (`relay`) |
| `completionReceipt` | só repassado; sem `verifyReceipt` |
| `OperationRules`, mensagem ao usuário, heartbeat, fraude, web, offline, reatestação, chaves transacionais | **fora desta onda** |
| Integração pronta para Django/Flask/FastAPI (dependência, decorador, `Depends`) | não existe; WSGI/ASGI neutros |

## Lugar declarado (`x-sentomaru-location`, #507)

Quando o app manda `x-sentomaru-location`, o adaptador o repassa à avaliação **como chegou**: sem validar, sem normalizar e sem
reescrever, para que um valor coberto pela assinatura (opcional, `Signature-Input`) continue conferindo no servidor. Sem o cabeçalho,
nada é inventado. Valor malformado também passa: quem decide é o servidor. O valor nunca vai ao log do adaptador. A coordenada é
declarada pelo app e não é prova de lugar, assinada ou não (`contracts/policy/geo-condition-v1.md`). Teste: `tests/test_integration.py`.

## Métrica local de recusas

Cada decisão chama o gancho de métrica uma vez com rótulos fechados: operação (da rota), resultado (`refused` ou o motivo de seguir), status e, **só na recusa**, o código da recusa (`"code": None` quando segue). O código é um dos que o adaptador emite ou que o servidor documenta para a avaliação (`DECISION_CODES`); qualquer outro, inclusive um `reasonCode` de política, vira `other`. O evento nunca leva sujeito, tenant, token, caminho nem corpo, e uma falha no gancho nunca muda a decisão.

**A contagem é local:** fica no processo do seu servidor, e nada é enviado ao Sentomaru.

```python
from collections import Counter
from sentomaru_verifier import create_sentomaru

refusals = Counter()  # ou um Counter do prometheus_client com os rótulos operation, status e code

def on_decision(event):
    if event["code"] is not None:  # None: a decisão seguiu
        refusals[(event["operation"], event["status"], event["code"])] += 1

sentomaru = create_sentomaru(..., on_decision=on_decision)  # o resto como em "Uso"
```

Uma alta de `proof-required` quer dizer chamadas que chegam **sem a assinatura do app** (sem `Signature`/`Signature-Input`): um script, um agente de IA ou outro cliente chamando a sua API sem passar pelo aplicativo. Junto com `proof-invalid` (assinatura que o Sentomaru recusou), é o primeiro sinal para investigar quem está chamando a rota.

## Avaliação web: leitura da resposta

Leitura da resposta de `web/evaluations` (Plano 46 / W-B02, regra do `Sentomaru.AspNetCore`): a resposta consultiva (`advisory: true`, `mode: "shadow"`, `recommendation` não vazia) vale sempre; a imposta (`advisory: false`, `mode: "enforce"`, `recommendation: "challenge"`, `challengeKind: "step_up"`) só numa chamada v2 (`Sentomaru-Web-Contract: 2`, com `accept_enforce`); qualquer outro 2xx vira `invalid_response`, status 502, sem resposta, e a resiliência da operação decide `requires_step_up`. O servidor não manda campo `enforced`. Funções: `is_advisory_answer`, `is_enforced_answer`. 

### Recibo de presença: conferência offline (Plano 46 / W-B02)

`verify_presence_receipt(receipt, pem_or_lookup)` confere o recibo de presença que o servidor emitiu (`sentomaru-web-presence-receipt/2`) com a chave pública do Trust do `keyId` dele (`/.well-known/sentomaru-trust-keys/keys/{keyId}.pub`): ECDSA P-256 com SHA-256, assinatura IEEE P1363 de 64 bytes em base64url canônico, sobre as 12 linhas de `presence_receipt_message`. O segundo argumento é o PEM ou uma função `keyId -> PEM | None`. Entrada ruim dá `False`, nunca exceção. Prova que o Sentomaru emitiu o recibo, não que é recente nem desta operação: compare `verifiedAt` com a sua janela e use `presence_receipt_matches`.

A assinatura precisa do extra opcional `receipt` (`cryptography==50.0.2`): instale com `pip install --require-hashes -r requirements-receipt.lock` (hashes fixados) ou `sentomaru-verifier-prov[receipt]`. Sem o extra, `verify_presence_receipt` lança `ReceiptDependencyMissing`; a mensagem, a comparação e o base64url continuam só na biblioteca padrão, e a instalação base não ganha dependência. Provado pelos 19 casos de `contracts/web/web-presence-receipt-vectors-v1.json` (`tests/test_presence_receipt.py`; o CI os roda com o lock instalado).

## Anti-ATO e cabeçalhos da borda (#608/#609, porte #635)

Os membros Anti-ATO do contrato do Fraud v1.2 (`leakedCredentialHit`, `ja4Automation`, `ja4Fingerprint`, `asnDatacenterOrTor`, `cdpAutomation`) passam pelo filtro `anti_ato_web_signals`: nulo ou de outro tipo fica fora (nunca vira `False`) e JA4 fora do formato é descartado. `leaked_credential_signal` só declara quando a consulta k-anônima terminou (fail-open: não terminou, nada é declarado). `edge_web_signals(headers, trust_edge_headers=..., shared_secret=..., trusted_providers=..., datacenter_or_tor_asns=...)` lê os cabeçalhos `X-Sentomaru-Edge-*` dos conectores de `integrations/edge/*` (um mapeamento nome → valor ou lista, sem diferenciar maiúsculas, ou um objeto com `get_all`) **só** com a chave ligada (padrão desligado: sem a borda, o cliente forja os cabeçalhos), exatamente um `X-Sentomaru-Edge-Auth` igual (tempo fixo) ao segredo do conector (16 a 512 ASCII visível; sem segredo válido não lê nada) e provedor listado (`cloudflare`, `aws-cloudfront`, `fastly-compute`, `envoy`, `nginx`; `cloudfront` e `fastly` são apelidos); cabeçalho repetido ou com vírgula é descartado, e ASN fora da lista do integrador não declara nada (nenhuma lista é baixada). `WebShieldClient.report_web_login_fraud(..., anti_ato_signals=...)` junta o resultado em `webSignals`. No servidor os códigos têm 0 ponto (só observação). Mesmo comportamento do porte Node e do adaptador .NET 4.37.0, provado pelos casos neutros de `contracts/sdk/web-anti-ato-vectors-v1.json` (`tests/test_web_anti_ato_vectors.py`).

## Guardrail de LLM/MCP (Plano 46 / W-B17, só SDK)

Porte do `SentomaruLlmGuardrailEngine` do adaptador .NET (`integrations/aspnetcore/SentomaruLlmGuardrails.cs`), para o backend que chama um LLM ou uma ferramenta MCP externa. Só biblioteca padrão, sem rede.

```python
from sentomaru_verifier import inspect_llm_text, inspect_llm_json, evaluate_mcp_tool_call

texto = inspect_llm_text(pergunta)                            # observa: allowed sempre True
corpo = inspect_llm_json(corpo_cru, enforce=True)             # str, bytes (UTF-8) ou valor já lido
mcp = evaluate_mcp_tool_call("buscar_pedido", args_cru, ["buscar_pedido"])  # enforce=True por padrão
if not mcp.allowed:
    return recusa(422, codigos=mcp.findings)                  # só os códigos, nunca o texto
chamar_llm(corpo.redacted_text)
```

`LlmGuardrailResult(allowed, prompt_injection_suspected, findings, redacted_text)` (imutável) traz os mesmos códigos do .NET (`prompt_injection_suspected`, `pii_email_redacted`, `pii_cpf_redacted`, `pii_cpf_shape_redacted`, `pii_cnpj_redacted`, `pii_cnpj_shape_redacted`, `pii_pan_redacted`, `json_too_deep`, `json_too_large`, `mcp_tool_not_allowed`). No JSON, o nome das propriedades é conferido contra injeção mas não é mascarado; número JSON de 11 a 19 dígitos com CPF, CNPJ ou cartão vira texto mascarado; acima de `MAX_JSON_DEPTH` (32) ou de `MAX_JSON_STRINGS` (10000) a resposta é recusa com `redacted_text` vazio.

**Limites, sem rodeio:** é lista de padrões, não modelo nem detector. Não pega injeção reescrita, indireta (num documento ou página que o LLM lê), codificada, partida em campos ou em outro idioma. Só mascara CPF, CNPJ, e-mail e cartão (este só com Luhn válido); todo número no formato de CPF ou CNPJ é mascarado e o dígito verificador só escolhe o achado (`pii_cpf_redacted` ou `pii_cpf_shape_redacted`, o mesmo para CNPJ). Nome, endereço, telefone e dado pessoal em texto livre passam. Resultado limpo quer dizer "nenhum padrão da lista", nunca "seguro". Não é sinal do Sentomaru, não entra no Nível de Garantia e nada chama o servidor: roda só no backend do integrador.

**Paridade com o .NET:** os casos neutros de `contracts/sdk/llm-guardrail-vectors-v1.json` foram gerados executando o motor .NET; o teste .NET (`SentomaruLlmGuardrailTests`), este porte (`tests/test_llm_guardrails.py`) e o porte Node os leem, e qualquer divergência falha o teste. Divergências deliberadas:

- Texto que não é JSON (inclusive `NaN` e `Infinity`, que o `json` do Python aceitaria) lança `ValueError`, e aninhamento acima de 512 níveis também; o .NET recebe um documento já lido (o `JsonDocument` padrão do chamador para em 64 níveis). Números são lidos com os dígitos originais.
- `\b` e `\d` são Unicode, como no .NET (o porte Node difere aqui).
- Chave JSON repetida: vale o último valor, na posição da primeira.

## Testes

```bash
cd integrations/python && python3 -m unittest discover -s tests -v   # sem dependências
```

| Camada | O que prova | Arquivo |
|---|---|---|
| A. Envelope | URI, corpo e cabeçalhos dos vetores positivos do SDK saem como assinados e a **assinatura ECDSA P-256 confere** sobre a base RFC 9421 reconstruída só do envelope (verificador em Python puro, só no teste); um byte trocado quebra | `tests/test_envelope.py`, `tests/p256.py` |
| B. Decisão | 50 casos da tabela acima, sem vazar `Authorization`/`Cookie`/token/sujeito em log nem no envelope | `tests/test_vectors.py` |
| C. Configuração | 22 casos; variáveis de ambiente não mudam nada | `tests/test_vectors.py` |
| E. Negativos | `@target-uri` hostil, proxy não confiável, sinais duplicados, 65537 bytes, chunked | `tests/test_vectors.py`, `tests/test_integration.py` |
| Cliente HTTP | Bearer, caminho com escopo, prazo total, redirecionamento, mapa de erros, resposta fora do contrato | `tests/test_client.py` |
| Ponta a ponta local | `wsgiref` (HTTP real) -> adaptador -> Sentomaru falso (stdlib); ASGI conduzido à mão | `tests/test_integration.py` |

### O que não foi provado

- **Contra a API real do Sentomaru** (camada D do desenho): não há `proofStatus=valid` obtido de uma API de verdade. Existe a assinatura verificada localmente sobre o envelope (camada A) e um Sentomaru falso.
- **Contra Flask, Django, FastAPI, Starlette, gunicorn, uWSGI ou Uvicorn reais**: o WSGI foi provado só sobre `wsgiref` (que não expõe o request-target cru nem corpo chunked) e o ASGI só com o protocolo conduzido à mão (`raw_path` e mensagens `http.request` escritos pelo teste). O comportamento de `RAW_URI` do gunicorn e de `raw_path` do Uvicorn está lido da especificação, não executado.
- **Empacotamento**: `pyproject.toml` foi validado só como TOML (dependências vazias, classificador privado). Nenhum `pip install`/`build` foi executado (o ambiente de desenvolvimento não tinha `setuptools` nem rede).
- **Python 3.10 e 3.11**: testado em 3.12 e 3.15; `requires-python = ">=3.10"` não foi exercitado nas versões mais antigas.
- **Paridade com o .NET**: os vetores foram escritos a mão a partir do código .NET e do desenho, não gerados dele, e nenhum teste .NET os lê.
- Carga, concorrência com muitas threads, WebSocket, HTTP/2 sem proxy, `Transfer-Encoding` exótico. O prazo de DNS é provado com `getaddrinfo` substituído por um que trava, não com um resolvedor real lento.
- Sem revisão independente.

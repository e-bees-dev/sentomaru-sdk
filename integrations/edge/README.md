# Conectores de borda (Plano 46 / W-B14)

Cinco conectores leves que **não** são WAF em linha: tiram todo cabeçalho `X-Sentomaru-Edge-*` que o cliente mandou e
carimbam metadados da borda para a origem. A origem (`Sentomaru.AspNetCore`, `AddSentomaruEdgeWebSignals` e
`SentomaruEdgeWebSignalExtensions.WithEdgeSignals` / `EvaluateWithEdgeSignalsAsync`) só lê esses cabeçalhos quando
`X-Sentomaru-Edge-Auth` traz o segredo compartilhado e o provedor é conhecido; aí declara sinais **só observe** da
avaliação web: `WEB_ASN_DATACENTER_OR_TOR` (ASN numa lista do consumidor), `WEB_JA4_AUTOMATION` (JA4 numa lista do
consumidor) e `WEB_AUTOMATION_HINT` (escore de bot abaixo do limiar configurado). Lista vazia = sinal não declarado
(UNKNOWN no servidor), nunca "limpo". IP do cliente e regra de WAF não são lidos. O que o consumidor já declarou não é
sobrescrito. O caminho do Fraud (`FraudEvaluationRequestDto.WithEdgeSignals`, `SentomaruEdgeSignalsOptions`; no Node,
`edgeWebSignals`) exige a mesma prova desde a 4.37.0: `TrustEdgeHeaders` sem `SharedSecret` válido não lê nada.

| Conector | De onde vem o segredo | O que carimba |
|---|---|---|
| `cloudflare-worker/` | binding secreto `SENTOMARU_EDGE_SECRET` | provedor, ASN, JA4, escore de bot |
| `fastly/` | Secret Store `sentomaru`, chave `edge-secret` (lido no listener `fetch`; backend `origin`) | provedor, ASN (geolocalização da Fastly), JA4 (`event.client.tlsJA4`); sem escore de bot próprio |
| `aws-cloudfront/` | cabeçalho customizado da **origem** no CloudFront (a Function não guarda segredo) | provedor, ASN, JA4 |
| `envoy/` | `request_headers_to_add` da rota, `%ENVIRONMENT(SENTOMARU_EDGE_SECRET)%` (`sentomaru-edge-example.yaml`) | provedor |
| `nginx/` | `$sentomaru_edge_secret` de um arquivo incluído só no proxy | provedor, ASN (GeoIP2), JA4 (módulo JA4) |

Contrato: `contracts/web/edge-signals-v1.md`. Todos removem **qualquer** `X-Sentomaru-Edge-*` vindo do cliente, e **só** esse prefixo:
os outros `X-Sentomaru-*` (`-Session`, `-Tx-Signature`, `-Location`, `-Operation` do SDK) chegam à origem intactos (#624). Exceção: o NGINX
padrão não remove cabeçalho por prefixo. O `nginx/sentomaru-edge-signals.conf` sobrescreve os sete nomes `X-Sentomaru-Edge-*`; para
remover também um nome desconhecido com esse prefixo, inclua antes o `nginx/sentomaru-edge-strip-openresty.conf`
(`more_clear_input_headers "X-Sentomaru-Edge-*"`, módulo headers-more, que vem no OpenResty). JA4 e ASN no NGINX **exigem módulos de
terceiros** (um módulo JA4 e o `ngx_http_geoip2_module` com base de ASN); sem eles, defina as duas variáveis vazias com `map` e o sinal
fica UNKNOWN. O Envoy usa o endereço da conexão (`use_remote_address: true`, `xff_num_trusted_hops: 0`) e não confia no `x-forwarded-for` que o
cliente manda.

Testes de comportamento contra `contracts/web/edge-signals-vectors-v1.json`: `node --test integrations/edge/test/`
(Cloudflare, Fastly, CloudFront), `python3 verification/edge/run_edge_proxies.py` (Envoy e NGINX nas imagens fixadas por
digest) e `SentomaruEdgeSignalsTests` (ingestão na origem). Job `edge-connectors` do `ci.yml`.

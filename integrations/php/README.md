# sentomaru-adapter-prov (PHP) — adaptador de servidor

> **Nome provisório (sufixo `-prov`), não publicado.** `ebees/sentomaru-adapter-prov` e o namespace `Sentomaru\Adapter` podem mudar; nenhum registro foi tocado. O nome definitivo, o registro e o repositório espelho do Packagist dependem do dono (ver "Publicação").
> **Versão 0.1.0, paridade parcial com o adaptador .NET 4.21.0** (tabela abaixo). Sem revisão independente: não é "concluído" nem "evidenciado".

## O que este pacote é — e o que não é

**Este pacote não verifica assinatura.** Quem verifica a prova RFC 9421 (assinatura, `Content-Digest`, concessão, nonce, política) é o **servidor Sentomaru**. O pacote monta o envelope da requisição do consumidor, chama `POST /v1/{org}/{app}/{env}/evaluations` com o token de workload e aplica a decisão (falha fechada). É o mesmo papel de `integrations/aspnetcore/`. Não há criptografia própria no caminho de decisão; a única conta local é o SHA-256 da ligação de token (`hash()` do PHP).

Sinais locais continuam `client_observed` e evadíveis; isto não é certificação de segurança do aplicativo nem do aparelho.

## Requisitos

- PHP `>=8.1` (testado em 8.1, 8.3 e 8.4) com `ext-curl`, `ext-intl` (a comparação de `anonymous`/`default` usa NFKC como a API), `ext-json` e `ext-mbstring`.
- O núcleo (namespace `Sentomaru\Adapter`, fora de `Psr15/`) não importa nenhum pacote. O Composer exige só os pacotes **de interfaces** PSR (`psr/http-message`, `psr/http-factory`, `psr/http-server-handler`, `psr/http-server-middleware`), para a camada PSR-15; não há biblioteca de HTTP, de criptografia nem de JSON de terceiros. Desenvolvimento: PHPUnit e `nyholm/psr7`, com `composer.lock` versionado.

## Uso (PSR-15: Slim, Mezzio, Symfony com a ponte PSR-7 etc.)

```php
use Sentomaru\Adapter\Psr15\{RelayMiddleware, SentomaruMiddleware};
use Sentomaru\Adapter\{Route, Sentomaru};

$sentomaru = Sentomaru::create([
    'environment'   => 'production',                  // padrão; nunca lido de APP_ENV nem do modo de depuração
    'baseAddress'   => 'https://sentomaru.example.com.br',
    'publicBaseUrl' => 'https://api.example.com.br',  // o que o app assina
    'org' => 'ebees', 'app' => 'exemplo', 'env' => 'prod',
    'workloadToken' => getenv('SENTOMARU_WORKLOAD_TOKEN'), // do secret store, nunca de arquivo versionado
    // desafio de inscrição: este tenant pertence a este usuário? null autoriza; ['status' => 403, 'body' => [...]] nega.
    'authorizeCaller' => static fn (array $caller, $request) => null,
]);

// 1. Repasse (antes de qualquer middleware que leia o corpo): POST /integrity/challenges,
//    /integrity/v1/{org}/{app}/{env}/installations e /sessions.
$app->add(new RelayMiddleware($sentomaru, $psr17Factory, $psr17Factory, '/integrity'));

// 2. A operação vem da rota, nunca do cabeçalho assinado. Depois da autenticação, antes do parser de corpo.
$app->post('/pedidos', $handler)->add(new SentomaruMiddleware($sentomaru, new Route('criar-pedido'), $psr17Factory, $psr17Factory));
```

O principal (claims JÁ validadas pela autenticação do consumidor: array, `ArrayAccess` ou objeto) vem do atributo `sentomaru.principal` da requisição, ou de um `callable` passado ao middleware. Sujeito padrão: `sub`; tenant: `tenant`, `tenant_id` (`subjectClaims`/`tenantClaims`/`contextResolver` mudam isto). Na rota, `$request->getAttribute('sentomaru.decision')` devolve o `Decision` (`evaluation`, `operationId`, `firstAdmission`, `observation`, `stepUpProceeded`).

### Corpo cru e alvo cru (riscos R1 e R2)

O `Content-Digest` cobre os bytes recebidos e a prova cobre o `@target-uri`. O middleware lê:

1. o **request-target cru** de `$_SERVER['REQUEST_URI']` (via `getServerParams()`), não do `getUri()` do PSR-7, que as implementações normalizam; só na falta dele usa `getRequestTarget()`;
2. o **corpo cru** do stream, no máximo 64 KiB + 1 byte. Stream rebobinável volta ao início para o controlador; stream que só avança é substituído por um novo com os mesmos bytes (por isso o `StreamFactory` opcional: sem ele, 503 e erro no log, nunca verificação sobre corpo reconstruído).

Ponha o `SentomaruMiddleware` **antes** de qualquer middleware que consuma o corpo (parser JSON, compressão). No PHP-FPM o corpo já chegou inteiro ao processo (`post_max_size` vale antes do adaptador), então o limite de 64 KiB protege a chamada ao Sentomaru, não a memória do processo.

### Laravel e outros frameworks sem PSR-15 (não implementado)

O Laravel não é PSR-15 nativo. Dois caminhos, **nenhum dos dois testado aqui**: a ponte `symfony/psr-http-message-bridge` para chamar os middlewares acima, ou um middleware fino próprio sobre o núcleo, que monta `new RequestView($request->getMethod(), $request->server->get('REQUEST_URI'), $headerPairs, $request->server->get('REMOTE_ADDR'), $request->isSecure(), $request->getContent())` e chama `$sentomaru->decide($view, new Route('criar-pedido'), $principal)`. O núcleo é neutro de framework. Um pacote `laravel` próprio não existe.

## Contrato (server-adapter-v1, S1+S2)

Mesmo contrato dos portes Node e Java; os casos neutros estão em `contracts/sdk/server-adapter-vectors-v1.json` (50 decisões, 22 configurações, 30 `@target-uri`, ligação de token) e são lidos por `tests/VectorsTest.php`.

| Situação | Resultado |
|---|---|
| Falta `Signature` ou `Signature-Input` (ou em branco) | 401 `proof-required`, sempre, `failOpen` ou não |
| Sem cliente | 503 `integrity-unavailable` |
| Corpo > 65536 bytes (inclusive sem `Content-Length`) | 413 `body-limit`, o Sentomaru não é chamado |
| Sem sujeito/tenant usável (ou `anonymous`/`default`, NFKC) | 403 `caller-context-missing` |
| `@target-uri` inválido | 400 `forward-format`, o Sentomaru não é chamado |
| Sentomaru fora (timeout, 5xx, exceção) | 503/status do servidor; nunca `allow` fabricado |
| Credencial do backend recusada (`workload-*`) | **503 `integrity-unavailable`** (divergência 1) |
| `allow`/`shadow` | executa; `firstAdmission == false` sem `allowOperationReplay` é 409 `operation-replayed` |
| `challenge` | 401 `challenge-required` + `challengeKind`; `step_up` só executa se `challengeHandler` responder `proceed` e não houver id de operação assinado; `fresh_signals`/`reattest`/desconhecido nunca consultam o gancho |
| `deny`, desconhecido, ausente | 403 com o primeiro `reasonCode` (ou `policy-denied`) |
| `assuranceLevel: 'observe'` | nunca bloqueia; **não protege** (quem omite os cabeçalhos passa) |

**Partida** (equivalente ao `ValidateOnStart`): `Sentomaru::create` lança `ConfigException` (todos os erros de uma vez) se `failOpen`, `allowAnonymousContext`, `baseAddress`/`publicBaseUrl` http, ausência de `publicBaseUrl` e de `knownProxies`, ou `enabled: false` sem `disabledAcknowledged` ocorrerem com `environment: 'production'` (o padrão). Flags não booleanas (`'false'`, `0`) são recusadas, não convertidas. Timeout acima de 5 min também.

**`@target-uri`**: base pública configurada + caminho e query **crus**. Recusa (400 `forward-format`): `//host/x` e `/\host`, absolute-form, espaço, não-ASCII, `\`, `[`, `%` sem hexadecimais, segmentos `.`/`..` (também `%2e`). Sem `publicBaseUrl`, `X-Forwarded-Proto/Host` só valem para pares em `knownProxies`; `Host` precisa ser um host simples.

**Liberação do id de operação**: admitido pela primeira vez e a resposta (ou uma exceção do controlador) termina em 5xx → `releaseOperation` (melhor esforço), para o retry do app não receber 409. É **síncrona**: acrescenta até `timeoutMs` (2 s) à resposta de erro.

### Divergências deliberadas do adaptador .NET 4.21.0

As quatro do porte Node (credencial recusada vira 503; `org`/`app`/`env` e `workloadToken` obrigatórios; `@target-uri` mais estrito; `environment` explícito) e mais:

1. Redirecionamento do Sentomaru vira 503 `store-unavailable`; o token de workload nunca segue um `Location`.
2. Respostas de inscrição/renovação/desafio só deixam passar os campos do contrato, e o `completionReceipt` da avaliação passa como veio, sem validação (recibo só repassado).
3. Claims padrão neutras (`sub`; `tenant`, `tenant_id`). O porte Node herda nomes de claims de um consumidor específico; este não.
4. `ttlSeconds` de renovação precisa ser inteiro no JSON (`600.0` é recusado; o JavaScript aceitaria).
5. Não há cancelamento pelo chamador (não existe `AbortSignal` no PHP); só os timeouts.
6. Um cabeçalho de requisição repetido chega ao PHP, na maioria dos SAPIs, já **fundido pelo servidor web** (`a, b`). `x-sentomaru-signals` repetido é descartado quando o PSR-7 mostra dois valores e também quando o valor único traz uma vírgula depois do primeiro valor JSON (`{..}, {..}`, sinal de fusão): mesmo efeito do .NET, que descarta o cabeçalho com mais de uma linha (há teste). Limite: só reconhece a fusão de valores JSON; `signature`/`signature-input` fundidos seguem como vieram e o servidor Sentomaru os recusa pela verificação. Não provado num SAPI real.

### Paridade com o .NET 4.21.0

| Grupo | Estado |
|---|---|
| Núcleo de decisão, falha fechada, validação de partida, `environment` explícito | feito |
| Envelope, `@target-uri` seguro, `KnownProxies`, corpo cru 64 KiB | feito |
| Ligação de token (E-06), id de operação/replay, step-up, `observe` | feito |
| Repasse: desafio, inscrição, renovação (`RelayMiddleware`) | feito |
| `completionReceipt` | só repassado; sem `verifyReceipt` |
| `OperationRules`, mensagem ao usuário, heartbeat, fraude, web, offline, reatestação, chaves transacionais | **fora desta onda** |
| Middleware Laravel, WordPress | não existem |

## Lugar declarado (`x-sentomaru-location`, #507)

Quando o app manda `x-sentomaru-location`, o adaptador o repassa à avaliação **como chegou**: sem validar, sem normalizar e sem
reescrever, para que um valor coberto pela assinatura (opcional, `Signature-Input`) continue conferindo no servidor. Sem o cabeçalho,
nada é inventado. Valor malformado também passa: quem decide é o servidor. O valor nunca vai ao log do adaptador. A coordenada é
declarada pelo app e não é prova de lugar, assinada ou não (`contracts/policy/geo-condition-v1.md`). Teste: `tests/Psr15Test.php`.

## Métrica local de recusas

Cada decisão chama o gancho de métrica uma vez com rótulos fechados: operação (da rota), resultado (`refused` ou o motivo de seguir), status e, **só na recusa**, o código da recusa (`'code' => null` quando segue). O código é um dos que o adaptador emite ou que o servidor documenta para a avaliação (`Pipeline::DECISION_CODES`); qualquer outro, inclusive um `reasonCode` de política, vira `other`. O evento nunca leva sujeito, tenant, token, caminho nem corpo, e uma falha no gancho nunca muda a decisão.

**A contagem é local:** fica no processo do seu servidor, e nada é enviado ao Sentomaru.

```php
$sentomaru = Sentomaru::create([
    // ...a configuração de "Uso"
    'onDecision' => static function (array $e) use ($counter): void {
        if ($e['code'] === null) {
            return; // a decisão seguiu
        }
        // por exemplo um contador do seu cliente Prometheus/StatsD com os rótulos operation, status e code
        $counter->inc([$e['operation'], (string) $e['status'], $e['code']]);
    },
]);
```

Em PHP-FPM cada requisição é um processo curto: o contador precisa de um armazenamento compartilhado no seu servidor (APCu, Redis do próprio serviço), como qualquer métrica PHP.

Uma alta de `proof-required` quer dizer chamadas que chegam **sem a assinatura do app** (sem `Signature`/`Signature-Input`): um script, um agente de IA ou outro cliente chamando a sua API sem passar pelo aplicativo. Junto com `proof-invalid` (assinatura que o Sentomaru recusou), é o primeiro sinal para investigar quem está chamando a rota.

## Limite de contexto (`checkRateLimit`): só dentro do processo

`WebShieldSupport::checkRateLimit` (Plano 46 / W-B10) guarda as janelas num array do próprio objeto. **Sob PHP-FPM
(um processo por requisição, ou workers que não compartilham memória) ele não limita nada**: cada requisição começa
com o array vazio. Use o limite por rota do verificador do gateway (`rateLimit`, contrato `gateway-verifier-v1.md`,
seção 12) ou um armazenamento compartilhado pelos workers; o pacote não traz armazenamento e não vai inventar um.
Só vale num processo de longa duração (Swoole, RoadRunner, ReactPHP, CLI).

Para não parecer que o limite foi conferido, sob `fpm-fcgi`, `cgi-fcgi` ou `cgi` (`PHP_SAPI`) a resposta vem com
`mode: 'unsupported'` (`allowed: true`, `wouldBlock: false`, `count: 0`), e um aviso vai ao log de erro do PHP uma vez
por processo (#628). Trate `unsupported` como "limite não aplicado aqui".

## Testes

```bash
docker build -t sentomaru-php-test integrations/php          # PHP + ext-intl + Composer (--build-arg PHP_VERSION=8.1|8.3|8.4)
docker run --rm -v "$PWD":/repo -w /repo/integrations/php sentomaru-php-test sh -c 'composer install --no-scripts --no-plugins && php vendor/bin/phpunit'
```

| Camada | O que prova | Arquivo |
|---|---|---|
| A. Envelope | URI, corpo e cabeçalhos dos 43 vetores positivos do SDK saem como assinados e a **assinatura ECDSA P-256 confere** (ext-openssl) sobre a base RFC 9421 reconstruída só do envelope; um byte trocado quebra; `headers` vazio sai como objeto JSON | `tests/EnvelopeTest.php` |
| B. Decisão | 50 casos da tabela acima, sem vazar `Authorization`/`Cookie`/token/sujeito em log nem no envelope | `tests/VectorsTest.php` |
| C. Configuração | 22 casos; `APP_ENV`/`NODE_ENV` não mudam nada | `tests/VectorsTest.php` |
| E. Negativos | `@target-uri` hostil, proxy não confiável, sinais duplicados, 65537 bytes (stream que só avança), `\n` final no alvo | `tests/VectorsTest.php`, `tests/Psr15Test.php`, `tests/EnvelopeTest.php` |
| Cliente HTTP | cURL real contra um Sentomaru falso (`php -S`): Bearer, caminho com escopo, timeout, redirecionamento, resposta > 1 MiB, mapa de erros, resposta fora do contrato | `tests/HttpClientTest.php` |
| Ponta a ponta local | cURL → backend do consumidor (`php -S` + Nyholm + os middlewares) → Sentomaru falso (`php -S`): corpo binário/UTF-8 e `REQUEST_URI` crus, decisões, 413, liberação após 5xx, repasse | `tests/IntegrationTest.php` |
| PSR-15 | middlewares com `FakeClient`: atributo de decisão, recusa JSON, principal, alvo cru, stream que só avança, liberação após exceção | `tests/Psr15Test.php` |

### O que não foi provado

- **Contra a API real do Sentomaru**: não há `proofStatus=valid` obtido de uma API de verdade. Existe a assinatura verificada localmente sobre o envelope (camada A) e um Sentomaru falso.
- **Contra Slim, Mezzio, Symfony ou Laravel reais**: só `nyholm/psr7` e o servidor embutido do PHP. O comportamento do corpo e do `REQUEST_URI` sob Apache, nginx + FPM, RoadRunner ou Swoole (onde o processo vive entre requisições e `Notices` dura mais) não foi exercitado.
- **Cabeçalhos repetidos** num SAPI real (divergência 6).
- **Paridade com o .NET**: os vetores foram escritos a mão a partir do código .NET e do desenho, não gerados dele, e nenhum teste .NET os lê.
- Carga, reaproveitamento de conexão (um `curl_init` por chamada), HTTP/2, PHP 8.5.
- Sem revisão independente.

## Publicação (nada foi feito)

O Packagist lê um repositório Git com `composer.json` **na raiz**; um subdiretório de monorepo não serve. Publicar exige um **repositório espelho só leitura** (um split de `integrations/php/`) ou um feed privado (Private Packagist, Satis ou o registro de pacotes do próprio Git). Nenhum dos dois foi criado nem escolhido; o nome do pacote e o do espelho também não. O `composer.json` não tem campo `version` (o Packagist lê a tag) e o `.gitattributes` deixa testes e Dockerfile fora do pacote distribuído.

## Shield Web

`WebShieldClient` chama as mesmas 7 rotas dos clientes .NET e Node: `web/csp-reports`, `web/evaluations`, `web/session-keys` (POST e DELETE), `web/session-nonces`, `web/session-proofs` e `fraud/evaluate`. Sem redirecionamentos e com prazo por chamada; o resultado é consultivo. Não cobre `web/passkey-*`, `web/dbsc/refreshes` nem `web/reauth-checks`. `webDeviceId` é `web-` + 32 hex, igual ao .NET (`contracts/sdk/server-adapter-vectors-v1.json`; o pseudônimo de referência são 43 caracteres base64url, como o `SentomaruWebPseudonym.Derive`). O limitador de contexto é **por processo** e, sob PHP-FPM, não limita nada: cada requisição começa vazia.

Leitura da resposta de `web/evaluations` (Plano 46 / W-B02, regra do `Sentomaru.AspNetCore`): a resposta consultiva (`advisory: true`, `mode: "shadow"`, `recommendation` não vazia) vale sempre; a imposta (`advisory: false`, `mode: "enforce"`, `recommendation: "challenge"`, `challengeKind: "step_up"`) só numa chamada v2 (`Sentomaru-Web-Contract: 2`, com `acceptEnforce`); qualquer outro 2xx vira `invalid_response`, status 502, sem resposta, e a resiliência da operação decide `requiresStepUp`. O servidor não manda campo `enforced`. Funções: `WebShieldSupport::isAdvisoryAnswer`, `WebShieldSupport::isEnforcedAnswer`. 

### Recibo de presença: conferência offline (Plano 46 / W-B02)

`WebPresenceReceipt::verify($receipt, $pemOrLookup)` confere o recibo de presença que o servidor emitiu (`sentomaru-web-presence-receipt/2`) com a chave pública do Trust do `keyId` dele (`/.well-known/sentomaru-trust-keys/keys/{keyId}.pub`): ECDSA P-256 com SHA-256, assinatura IEEE P1363 de 64 bytes em base64url canônico (convertida para DER para o `openssl_verify`), sobre as 12 linhas de `WebPresenceReceipt::message`. O segundo argumento é o PEM ou uma função `keyId => ?string`. Entrada ruim dá `false`, nunca exceção, e a fila de erros do OpenSSL fica vazia. Usa `ext-openssl`, agora declarada no `composer.json`. Prova que o Sentomaru emitiu o recibo, não que é recente nem desta operação: compare `verifiedAt` com a sua janela e use `WebPresenceReceipt::matches`. Provado pelos 19 casos de `contracts/web/web-presence-receipt-vectors-v1.json` (`tests/WebPresenceReceiptTest.php`).

### Anti-ATO e cabeçalhos da borda (#608/#609, porte #635)

Os membros Anti-ATO do contrato do Fraud v1.2 (`leakedCredentialHit`, `ja4Automation`, `ja4Fingerprint`, `asnDatacenterOrTor`, `cdpAutomation`) passam pelo filtro `WebAntiAto::webSignals`: nulo ou de outro tipo fica fora (nunca vira `false`) e JA4 fora do formato é descartado. `WebAntiAto::leakedCredentialSignal` só declara quando a consulta k-anônima terminou (fail-open: não terminou, nada é declarado). `WebAntiAto::edgeWebSignals($request->getHeaders(), ...)` lê os cabeçalhos `X-Sentomaru-Edge-*` dos conectores de `integrations/edge/*` **só** com a chave ligada (padrão desligado: sem a borda, o cliente forja os cabeçalhos), exatamente um `X-Sentomaru-Edge-Auth` igual (tempo fixo) ao segredo do conector (16 a 512 ASCII visível; sem segredo válido não lê nada) e provedor listado (`cloudflare`, `aws-cloudfront`, `fastly-compute`, `envoy`, `nginx`; `cloudfront` e `fastly` são apelidos); cabeçalho repetido ou com vírgula é descartado, e ASN fora da lista do integrador não declara nada (nenhuma lista é baixada). `reportWebLoginFraud(..., challengeResult: ..., antiAtoSignals: ...)` junta o resultado em `webSignals`. No servidor os códigos têm 0 ponto (só observação). Mesmo comportamento do porte Node e do adaptador .NET 4.37.0, provado pelos casos neutros de `contracts/sdk/web-anti-ato-vectors-v1.json` (`tests/WebAntiAtoTest.php`).

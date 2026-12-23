# Changelog

## 1.1.0

Upload assinado (W-B01, #631). Sem publicação: publicar é ato do dono.

- `encodeFormData(formData)`: serializa o `FormData` uma vez (por um `Request`) e devolve `{ bytes, contentType }`. `signFormData({ formData, keyPair, keyId, nonce, url })` assina esses bytes já montados e devolve `{ body, contentType, headers }`; envie `body` como está, com os `headers` (inclui o `Content-Type` com a fronteira dos bytes). Nunca remonte o multipart: a fronteira é escolhida pelo navegador.
- `signUpload({ file, ... })` assina os bytes de um `Blob`/`File` (até 32 KiB) e devolve o mesmo formato, com o `Content-Type` do arquivo. Acima de 32 KiB continua valendo `fileManifest`.
- Angular: o interceptor passa a assinar `FormData` (antes dava erro `unsignable-body`): serializa uma vez, assina e troca o corpo por esses bytes (`ArrayBuffer`) com o `Content-Type` certo. Mudança de comportamento: quem tratava o erro de `FormData` no Angular passa a ter o pedido assinado.
- React/SPA: `createSentomaruUpload(opções)(url, formDataOuArquivo)` sobre o `fetch` assinado (POST para `FormData`, PUT para `Blob`/`File`).
- `signRequest` e `normalizeBodyBytes` continuam recusando `FormData`; mensagem e tipos apontam para `encodeFormData`/`signFormData`.
- Vetores novos em `contracts/web/web-sdk-adapter-vectors-v1.json`: `formdata-signer`, `upload-file` e `formdata-angular`, verificados também pelo .NET (`WebSdkAdapterParityTests`). Os vetores antigos foram regenerados (chaves novas).
- Tamanho do pacote (`npm pack`): 30.151 bytes comprimido, 99.702 descompactado, 13 arquivos (1.0.3: 29.328 e 96.450).
- Navegadores: `web-sdk-browsers.yml` roda a matriz em Chrome (Chromium) e Firefox sem interface e guarda o relatório no S3 de evidência. Safari fica fora (desescopado pelo dono em 18/12/2026).
- `sentomaru-web-presence.mjs` ganha três comentários `nosemgrep` com justificativa (`unsafe-dynamic-method` em `ceremony`, `detect-redos` nas duas conferências do `rpId`), sem mudar uma linha de código (#845). Por isso o hash dele muda a partir da 1.1.0.
- O `SRI.json` ganha a entrada `1.1.0`. Mudaram `sentomaru-web-signer.mjs`, `sentomaru-web-adapters.mjs` e (só comentários) `sentomaru-web-presence.mjs`; os outros dois repetem o hash da 1.0.3. A 1.1.0 não foi publicada, então a entrada ainda pôde ser corrigida; as das versões publicadas não mudam.

## 1.0.3

Contornos do DOM-guard (`@ebees/sentomaru-web/dom-guard`, item 3 do lote w218). Mesma garantia LGPD de antes: só a tag e a **origem** de destino; nunca valor, caminho, query, cookie ou corpo. Sem publicação.

- Com `watchNetwork`, o guard também audita a origem de `new Image().src = url` (o setter de `HTMLImageElement.prototype.src` é embrulhado e restaurado em `stop()`) e de `new WebSocket(url)` e `new EventSource(url)` (construtores embrulhados, protótipo preservado, restaurados em `stop()`). Violação: `unauthorized_egress_origin`, tag `NETWORK`.
- `<button formaction>` e `<input formaction>` de outra origem: `unauthorized_form_action` com tag `BUTTON` ou `INPUT`. O seletor da varredura e o filtro de atributos passam a cobrir `formaction`, `data` e `srcdoc`.
- `<object data>` de outra origem: `unauthorized_object_origin`; `<embed src>` de outra origem: `unauthorized_embed_origin`.
- `<iframe srcdoc>` é marcado (`unauthorized_iframe_srcdoc`, origem `inline`) quando `allowInlineScripts` é falso.
- Origem `null` (URL `data:` e outras opacas) não é mais auditada como destino: não há para onde mandar dado. Mudança de comportamento para `fetch`, `sendBeacon` e XHR com URL `data:`, que antes apareciam como violação com origem `null`.
- Tipos: `DomViolationKind` ganha os três `kind` novos e `DomViolation.tag` ganha `OBJECT`, `EMBED`, `BUTTON` e `INPUT`.
- Continua fora (limites declarados no README): alteração do texto de script inline já existente (G6) e ouvinte de teclado na mesma origem (G7).
- O `SRI.json` ganha a entrada `1.0.3`. Só `sentomaru-dom-guard.mjs` mudou; os outros quatro arquivos repetem o hash da 1.0.2.

## 1.0.2

Republicação da 1.0.1 com os módulos. A 1.0.1 foi para o npm em 10/12/2026 sem a pasta `dist/` (só `package.json`, `SRI.json`, `README.md` e os `.d.ts`): `dist/` não é versionada e o job `package` do `web-sdk-release.yml` empacotava sem o build. O TypeScript compilava, mas o import em tempo de execução não resolvia (relato do Onigashima em e-bees-dev/ExampleBackend#1759). **Não use a 1.0.1.**

- Código idêntico ao da 1.0.1: o SRI de cada `.mjs` é o mesmo da 1.0.1.
- O job `package` roda `node scripts/build.mjs --check` antes do `npm pack` e confere o tarball com `ops/ci/check_npm_tarball.py`: falha se faltar qualquer arquivo de `files`, `main`, `types` ou `exports`.
- `typesVersions` para os subcaminhos `session`, `adapters`, `presence` e `dom-guard`: um projeto com `moduleResolution: node` (clássico), que não lê `exports`, encontra os tipos sem mapear `paths` no `tsconfig`.

## 1.0.1

`publishConfig.provenance` passa a `false`, igual ao `--provenance=false` do `web-sdk-release.yml` (runner próprio; o pacote publicado não leva atestado de proveniência). O interceptor Angular passa a ser testado também com o `rxjs` real (devDependency da raiz; o pacote segue sem dependência), e há um workflow manual `web-sdk-browsers` para Chromium, Firefox e WebKit (#637).

Correção de `buildTransactionalPresenceChallenge` (`@ebees/sentomaru-web/presence`, Plano 46 / W-B03, #602), aprovada pelo dono em 07/12/2026: a 1.0.0 usava outra pré-imagem (`sentomaru:presence:v1|operation|payloadDigest|nonce`) e o desafio **nunca** casava com o que o servidor emite em `POST …/web/presence-challenges`. Agora é o desafio de `contracts/web/web-presence-v1.md` seção 2 (SHA-256 das sete linhas LF: rótulo `sentomaru-web-presence-v1`, nonce, `org/app/env`, `subjectRef`, `operation`, `operationId`, `payloadDigest`), conferido contra todos os vetores de `contracts/web/web-presence-vectors-v1.json` (desafios e entradas recusadas). **Mudança de assinatura**: passam a ser obrigatórios `scope`, `subjectRef` e `operationId`; o `nonce` é o de 16 bytes que o servidor devolve; aceita `payloadDigest` pronto. Entrada fora do formato lança `TypeError`. Sai como correção (1.0.1) e não como versão maior porque a função da 1.0.0 nunca produziu um desafio que o servidor aceitasse: nenhum chamador que funcionasse pode quebrar com a mudança. O SRI muda só para `sentomaru-web-presence.mjs` e, pela correção abaixo, `sentomaru-dom-guard.mjs`. Não publicada.

Correção do DOM-guard anti-skimming (W-188, achado 13 do diagnóstico do Plano 46), sem publicação:

- `scanNode` inspeciona a subárvore inteira do nó inserido (`querySelectorAll('script,iframe,form,link')`), não só o nó raiz: um `<div><script src=evil></script></div>` deixa de passar.
- `createDomGuard` faz uma varredura inicial do DOM já presente ao iniciar (nós injetados antes do observer não escapam).
- `inspectDomNode` passa a cobrir `<link href>` de outra origem (`unauthorized_link_origin`), e o observer também observa o atributo `href`.
- Opção opt-in `watchNetwork`: embrulha `fetch`, `XMLHttpRequest.open` e `navigator.sendBeacon` para auditar a ORIGEM de saída (nunca o corpo; LGPD), restaurada em `stop()`.

Mesma garantia de privacidade e opt-in de antes: nunca lê valores de campo, cookies ou PII, só tag e origem. Testes incluem o bypass do script aninhado, a varredura inicial, o `<link>` e o watch de rede com restauração.

Correções dos adaptadores e do corpo assinado (#621, achados 11 e 12 do diagnóstico), na mesma 1.0.1:

- `createAngularInterceptor` devolve um Observable (era `async function`, uma Promise que quebrava o `HttpClient`): o app passa `{ from, switchMap }` do próprio `rxjs` (o pacote continua sem dependência); a assinatura só acontece no `subscribe`. **Mudança de uso**: `rx` passou a ser obrigatório. Como a forma anterior nunca funcionou dentro do Angular, nenhum chamador que funcionasse quebra.
- Os dois adaptadores falham fechado: sem material de prova, corpo que não se assina ou erro na assinatura, nada é enviado (`SentomaruSigningError`, um `TypeError` com `code`). Enviar sem assinatura exige `failClosed: false` **e** `onUnsigned(reason, …)`, chamado antes do envio.
- `createSentomaruFetch` monta o `Request` antes e assina os bytes do corpo dele: lê o corpo de um `Request` passado como entrada e assina `FormData` (o boundary já está fixo no `Request`). Step-up só pela resposta estruturada do Sentomaru.AspNetCore (401, `code: challenge-required`, `challengeKind: step_up`), sem procurar texto; `retryAfterStepUp` assina de novo com nonce novo.
- `normalizeBodyBytes` deixa de inventar uma serialização própria de `FormData` (o servidor nunca recebia aqueles bytes): recusa (`unsignable-body`). Corpo acima de 32 KiB é recusado (`body-too-large`), o mesmo teto do `ProofFrom`; para arquivo grande, `fileManifest(file)`. `bodyForSigning` aceita `URLSearchParams` e `ArrayBufferView`.
- Declarações TypeScript (`types/*.d.ts`) para `.`, `./session`, `./adapters` e `./dom-guard`, conferidas com `tsc --noEmit --strict` (`npm run check:types`, no job `web-sdk-tests`).
- Paridade JS → .NET: `contracts/web/web-sdk-adapter-vectors-v1.json` tem requisições assinadas por este SDK e conferidas por `ProofFrom` e pelo verificador do servidor (`WebSdkAdapterParityTests`).

Presença transacional de verdade (#626) e sondagem honesta (#627 item 4), na mesma 1.0.1:

- `createPresenceCredential` e `getPresenceAssertion` chamam `navigator.credentials.create` e `.get` (a 1.0.0 só calculava o desafio): `attestation: "none"`, `residentKey: "preferred"`, algoritmos `[-7, -257]`; devolvem os membros base64url que as rotas `POST …/web/presence-credentials` e a avaliação v2 leem, nunca o `userHandle`. Com `binding`, um desafio que não é o da operação e do payload na tela lança `challenge-mismatch` antes do prompt. Erros do navegador viram `SentomaruPresenceError` com código fechado (`unsupported`, `not-allowed`, `security`, `invalid-state`, `aborted`, `challenge-mismatch`, `invalid-input`, `malformed-response`, `failed`).
- `probeBrowserCapabilities` deixou de ler `navigator.userAgentData` para "detectar" DBSC: `dbscHeaderSupported` é sempre `null` (não há API de script para DBSC) e o nível `full-dbsc-bound` saiu (o mais alto é `full-bound`). **Mudança de saída**: como o valor anterior era palpite pela marca do navegador, nenhum chamador podia depender dele com razão. Novo `probePresenceSupport`, assíncrono, que pergunta ao navegador e responde `null` quando ele não diz.
- Tipos `types/sentomaru-web-presence.d.ts` e entrada `types` em `./presence`.
- Paridade JS → .NET: `contracts/web/web-presence-sdk-vectors-v1.json` (registro e asserção deste SDK sobre autenticador em software) passa pelas rotas reais e dá recibo do Trust verificável (`WebPresenceSdkParityTests`). Navegador e autenticador reais: não rodaram.

## 1.0.0-rc.2

Acréscimo, sem mudança no assinador (o SRI de `sentomaru-web-signer.mjs` é o mesmo da rc.1): `sentomaru-web-session.mjs`, exportado como `@ebees/sentomaru-web/session`, com a chave não extraível no IndexedDB, o `keyId` derivado da chave pública, a regra de rotas assinadas (só a origem da página), a serialização única do corpo e o assinador que pede um nonce por requisição (plano 39, W2). Primeira execução em navegador real: `docs/sdk/provas/web-navegador-real-2026-12-01.md`. Não publicada.

## 1.0.0-rc.1

Primeira candidata da numeração reiniciada em 22/11/2026 (nada foi publicado em registro público antes). Sem histórico anterior neste arquivo; o que a candidata prova e o que não prova está em `docs/sdk/matriz-sdk-aparelho.md`.

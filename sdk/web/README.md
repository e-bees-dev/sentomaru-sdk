# @ebees/sentomaru-web

Browser side of the Sentomaru web channel: signs one HTTP request with a **non-extractable** WebCrypto P-256 key, in the strict profile of RFC 9421 that the server verifies
(`contracts/web/web-request-signature-v1.md`). It uses only the platform's `crypto.subtle`, no cookie, storage or identifier. The signal it enables is **advisory**:
code running in the page's own origin can also ask for a signature (stated limit, not solved).

```js
import { generateSessionKey, exportPublicKey, signRequest } from '@ebees/sentomaru-web';

const keyPair = await generateSessionKey();            // non-extractable; the caller decides where it lives (IndexedDB can store it)
const publicKey = await exportPublicKey(keyPair);       // SubjectPublicKeyInfo, base64: what the backend registers for the session
const headers = await signRequest({ keyPair, keyId, nonce, method: 'POST', url, body });   // Content-Digest, Signature-Input, Signature
```

## Session helpers (1.0.0-rc.2, `@ebees/sentomaru-web/session`)

Framework-free helpers for a page that signs some of its own API calls (the Angular + ASP.NET Core consumer guide is part of the integration documentation):

```js
import { indexedDbKeyStore, loadOrCreateSessionKey, matchSignedRoute, createRequestSigner } from '@ebees/sentomaru-web/session';

const { keyPair, keyId, publicKey } = await loadOrCreateSessionKey({ store: indexedDbKeyStore() }); // one non-extractable pair per browser profile, in IndexedDB
// after login: send { keyId, publicKey } to YOUR backend, which registers it for the session (Sentomaru web/session-keys)
const rules = [{ method: 'POST', path: '/api/orders/checkout' }, { method: 'POST', path: /^\/api\/documents\/[^/]+\/sign$/ }];
if (matchSignedRoute(rules, { method, url })) {                            // same origin only
  const signer = createRequestSigner({ keyPair, keyId, fetchNonce });      // fetchNonce asks YOUR backend (Sentomaru web/session-nonces)
  const { headers, send, contentType } = await signer.sign({ method, url, body }); // send `send`: the exact bytes that were signed
}
```

`bodyForSigning` signs a string, bytes, a plain object (as JSON) and, since 1.0.1, `URLSearchParams` (as the `application/x-www-form-urlencoded` text `fetch` sends,
returned in `send` with that `contentType`). It refuses with a `SentomaruSigningError` (a `TypeError` with `code`): `FormData` (the browser picks the multipart
boundary when it sends; use `createSentomaruFetch`, below), `Blob` (read it first) and any body over 32 KiB. A stored value that is not a non-extractable P-256 pair is
replaced, never used. Clearing site data removes the key.

## Signed uploads (1.1.0, #631)

```js
import { signFormData, signUpload } from '@ebees/sentomaru-web';
const { body, headers } = await signFormData({ formData, keyPair, keyId, nonce, url });   // headers include Content-Type with the boundary of `body`
await fetch(url, { method: 'POST', headers, body });                                        // send `body` as it is, never the FormData again
const file = await signUpload({ file, keyPair, keyId, nonce, url, method: 'PUT' });         // Blob/File up to 32 KiB
```

React / SPA: `createSentomaruUpload(options)(url, formDataOrFile)` over the signed fetch. The 32 KiB limit (`MAX_SIGNED_BODY_BYTES`) still holds; for a bigger file sign
`fileManifest(file)`. Package size at 1.1.0 is in `CHANGELOG.md`.

## What can be signed, and uploads (1.0.1, #621)

The server checks the `Content-Digest` against the bytes your backend forwards (`SentomaruWebSession.ProofFrom` in Sentomaru.AspNetCore), so the SDK signs only bytes
that are known before sending and are the ones sent:

| Body | Low-level `signRequest` | `createSentomaruFetch` | Angular interceptor |
| --- | --- | --- | --- |
| string, JSON, bytes | yes | yes | yes (`serializeBody()`) |
| `URLSearchParams` / `HttpParams` | yes (`toString()`, what `fetch` sends) | yes | yes |
| `Blob` / `File` | yes (its bytes) | yes | yes |
| `FormData` | **refused** by `signRequest`; since 1.1.0 `signFormData` signs the multipart bytes it built (`encodeFormData`) | yes: the `Request` is built first and its multipart bytes, boundary included, are signed | yes since 1.1.0: serialized once, those bytes (ArrayBuffer) are signed and replace the body, with the boundary's `Content-Type` |
| `ReadableStream` | refused | refused | refused |
| over 32 KiB (`MAX_SIGNED_BODY_BYTES`) | refused (`body-too-large`) | refused | refused |

For a file over 32 KiB, sign a small request carrying `await fileManifest(file)` (`{ name, type, size, sha256 }`) and upload the file in a second request; your backend
compares the SHA-256 of the bytes it receives with the signed manifest. The file itself is not signed. The JS output is checked on the .NET side: requests signed by
this SDK (`contracts/web/web-sdk-adapter-vectors-v1.json`, made by `node scripts/gen-adapter-vectors.mjs`) go through `ProofFrom` and the server verifier in
`WebSdkAdapterParityTests`.

## Framework adapters (`@ebees/sentomaru-web/adapters`, corrected in 1.0.1, #621)

Both adapters **fail closed**: when a request that should be signed cannot be (no proof material, a body that cannot be signed, a signing error) nothing is sent and
you get a `SentomaruSigningError`. `failClosed: false` sends it unsigned only with an `onUnsigned(reason, { method, url })` callback, which is called first, so every
unsigned send is on record. By default `POST`, `PUT`, `PATCH` and `DELETE` are signed (`match` changes that).

Angular (`HttpInterceptorFn`, returns an Observable; the package does not depend on RxJS, so pass `from` and `switchMap` from your app):

```ts
import { HttpInterceptorFn, provideHttpClient, withInterceptors } from '@angular/common/http';
import { from, switchMap } from 'rxjs';
import { createAngularInterceptor } from '@ebees/sentomaru-web/adapters';

export const sentomaruInterceptor: HttpInterceptorFn = createAngularInterceptor({
  rx: { from, switchMap },
  getProofMaterial: async ({ method, url }) => ({ keyPair, keyId, nonce: await fetchNonce() }), // one fresh nonce per request
});
// providers: [provideHttpClient(withInterceptors([sentomaruInterceptor]))]
```

Nothing is signed until HttpClient subscribes. Since 1.1.0 a `FormData` body is signed too: the interceptor serializes it once, signs those bytes and sends them as the
body with the matching `Content-Type` (never rebuild the multipart: the boundary is random). A body it cannot sign (a stream, over 32 KiB) makes the Observable error.

React, Next.js or a plain SPA:

```js
import { createSentomaruFetch } from '@ebees/sentomaru-web/adapters';

const sFetch = createSentomaruFetch({
  getProofMaterial: async () => ({ keyPair, keyId, nonce: await fetchNonce() }),
  onStepUp: async response => runPasskeyStepUp(),   // return false to skip the retry
  retryAfterStepUp: true,                            // signs again with a fresh nonce and sends once more
});
await sFetch('/api/upload', { method: 'POST', body: formData });   // a Request input keeps its own body, which is what gets signed
```

A step-up is only the structured answer of Sentomaru.AspNetCore: HTTP 401, JSON, `code: "challenge-required"` and `challengeKind: "step_up"` (`isStepUpResponse`). A
401 for another reason, `fresh_signals`, or text that merely mentions "step_up" is not one.

## TypeScript

Each entrypoint ships a declaration file (`types/*.d.ts`, wired in `exports`). `npm run check:types` compiles an Angular-shaped and a React-shaped
consumer through the package's own exports under `tsc --noEmit --strict` (TypeScript from the repository's root lockfile; CI job `web-sdk-tests`). The Angular and RxJS
declarations it uses are local copies of their public shape (`types-check/framework-shapes.d.ts`), not the packages.

## Distribution (decision D-W4, 12/11/2026)

Distributed as an **npm package** with the **SRI documented per version** in [`SRI.json`](SRI.json). The package ships one file, `dist/sentomaru-web-signer.mjs`, which is the
source copied byte for byte (no minifier, no transform), so what you audit is what runs. To pin it in a page that loads the file from your own origin:

```html
<script type="module" src="/vendor/sentomaru-web-signer.mjs" integrity="sha384-…"></script>
```

Take the value for your version from `SRI.json` (or compute it: `openssl dgst -sha384 -binary sentomaru-web-signer.mjs | openssl base64 -A`, prefixed with `sha384-`). An SRI
entry of a released version is never edited; a changed file is a new version. `npm run check:sri` fails when the file and the documented value disagree.

## Transactional presence (1.0.1, `@ebees/sentomaru-web/presence`, #626)

The page runs the WebAuthn ceremonies; the consumer's backend talks to Sentomaru and adds what only it knows (`subjectRef`, its own `origins`). Nothing is verified
in the browser: the server verifies.

```js
import { createPresenceCredential, getPresenceAssertion, SentomaruPresenceError } from '@ebees/sentomaru-web/presence';

// Registration: `challenge` from POST …/web/presence-credentials/challenges (via your backend); userHandle is opaque bytes your backend made.
const credential = await createPresenceCredential({ challenge, rpId: 'shop.example.test', rpName: 'Shop', userHandle, userName });
// -> { rpId, credentialId, clientDataJson, attestationObject }: your backend posts them with subjectRef and its origins.

// Transaction: `challenge` and `nonce` from POST …/web/presence-challenges for (operation, operationId, payloadDigest).
const presence = await getPresenceAssertion({
  challenge, rpId: 'shop.example.test', allowCredentialIds: [credential.credentialId],
  binding: { scope: 'acme/web/prd', subjectRef, operation: 'document_sign', operationId, nonce, payload: bodyBytesToExecute },
});
// -> the `presence` member of the v2 evaluation minus `origins`. A challenge not bound to the operation and payload on screen throws
//    SentomaruPresenceError 'challenge-mismatch' before any prompt.
```

- `create` asks for `attestation: "none"`, `residentKey: "preferred"`, ES256 then RS256. `get` never returns `userHandle`.
- Every failure is a `SentomaruPresenceError` with a closed `code` (`unsupported`, `not-allowed`, `security`, `invalid-state`, `aborted`, `challenge-mismatch`,
  `invalid-input`, `malformed-response`, `failed`); nothing is retried.
- `buildTransactionalPresenceChallenge` recomputes the challenge of contracts/web/web-presence-v1.md section 2 (1.0.0 computed another digest; fixed in 1.0.1).
- `probeBrowserCapabilities()` is feature detection only. `dbscHeaderSupported` is always `null`: DBSC has no script API, so a page cannot know (before #627 it was
  guessed from the browser brand). `await probePresenceSupport()` asks the browser about passkeys and answers `null` where it does not say.
- Parity: `contracts/web/web-presence-sdk-vectors-v1.json` (made by `node scripts/gen-presence-sdk-vectors.mjs` over the software authenticator in `test-support/`)
  goes through the server's real routes and gives a Trust receipt that verifies offline (`WebPresenceSdkParityTests`, `WebPresenceAdapterTests`).

The server routes are behind a flag that is off. No real browser or authenticator has run the presence flow.

## DOM guard (1.0.3, `@ebees/sentomaru-web/dom-guard`, opt-in)

Opt-in, só de observação, para **laboratório**: não vai a produção e não bloqueia nada. Não lê valor de campo, cookie, corpo de requisição nem caminho/query de URL: cada violação traz `kind`, `tag`, `origin` e `observedAt`.

**O que vê** (sem `watchNetwork`, só o DOM): `<script src>` e `<script>` inline de outra origem; `<iframe src>` e `<iframe srcdoc>` (este com `allowInlineScripts` falso); `<form action>`, `<button formaction>` e `<input formaction>`; `<link href>`; `<object data>`; `<embed src>`. A varredura cobre a subárvore do nó inserido e o DOM já presente ao iniciar.

**O que vê com `watchNetwork: true`** (embrulha e restaura em `stop()`): `fetch`, `XMLHttpRequest.open`, `navigator.sendBeacon`, o setter `src` de `HTMLImageElement` (beacon por `new Image().src`), e os construtores `WebSocket` e `EventSource`. Em todos, só a origem de destino é registrada; URL `data:` não é auditada.

**O que não vê:**
- alteração de texto de script inline já existente (`script.text = …`): o observer não acompanha `characterData`, e observar o texto custaria caro sem dar origem (G6);
- ouvinte de teclado na mesma origem: o guard não lê valores, por desenho (G7);
- requisição feita por caminho que não passa pelas APIs acima (por exemplo, `Element.setAttribute` em tipos fora da lista, ou um `Worker` com rede própria);
- qualquer coisa de servidor: o guard só registra, e quem decide é o consumidor.

Uso: `createDomGuard({ root: document, allowedOrigins, selfOrigin, watchNetwork, onViolation })`, e `stop()` ao sair. Os tipos estão em `types/sentomaru-dom-guard.d.ts`.

## Not done here

Nothing is published: releasing is a manual step the owner authorises. The Angular interceptor is tested in Node against a minimal Observable with RxJS semantics
(`test-support/mini-rx.mjs`) and type-checked against local copies of the Angular and RxJS declarations; and against the real `rxjs`
(`test-support/rxjs-real.test.mjs`, #637); and inside a real Angular 22 `HttpClient` in the browser (laboratory only, `verification/web_angular/`); a consumer's AOT build has not been exercised. `publishConfig.provenance` is `false`: the release workflow runs on a self-hosted runner, where npm cannot make a provenance statement, so the published package carries none. The
unit tests run in Node. The first real-browser run (Playwright Chromium and WebKit, 01/12/2026; Firefox not run) is recorded in
`docs/sdk/provas/web-navegador-real-2026-12-01.md` and is repeated with `npx playwright test --config verification/web_signer_browser/playwright.config.ts` from the
repository root. Since #637 the same command also runs the interceptor (real `rxjs`) and the DOM guard, and the manual workflow
`web-sdk-browsers` runs it on the LAN host; it is not a required CI gate and the workflow has not run yet. The same suite passed 9 of 9 on the LAN host on 08/12/2026, Firefox included.

## Message for the end user (0.2.0)

When your backend blocks an operation, show the user a fixed text that says some critical operations are blocked until approval, without code, reason or detection detail (`contracts/sdk/user-message-v1.md`). Languages: `pt-BR`, `en`, `es` (resolved from the tag; anything else is `en`). Override per language if you want your own wording; a blank override is ignored.

```js
import { userMessage } from '@ebees/sentomaru-web';
userMessage('verification_denied', { locale: navigator.language });                        // default text
userMessage('verification_denied', { locale: 'es', overrides: { es: 'Su texto.' } });        // your text
```

Situations: `attestation_failed`, `verification_denied`, `challenge`, `defer`, `unavailable`, `enrollment_pending` (another value gives `null`). The signer itself shows nothing to the user and its behaviour is unchanged.

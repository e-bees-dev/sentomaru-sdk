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

## Shield (1.2.0, `@ebees/sentomaru-web/shield`)

One call turns on the browser side for one API origin. The browser measures, signs and answers; counting and deciding stay in your server.

```js
import { createSentomaruShield, signing, loginChallenge, stepUp, automationHint, ptBR } from '@ebees/sentomaru-web/shield';

export const shield = createSentomaruShield({
  use: [
    signing({ routes: [{ method: 'POST', path: '/api/pay' }] }),
    loginChallenge({ routes: [{ method: 'POST', path: '/api/login' }] }),
    stepUp(),
    automationHint(),
  ],
  messages: ptBR,                            // or en, es, or { ...ptBR, 'login-throttled': '...' }
  onEvent: event => { document.querySelector('#notice').textContent = event.message; }, // { type, code, message, route?, reason?, ... }
});
```

| Transport | Line |
| --- | --- |
| Angular | `provideHttpClient(withInterceptors([shield.angular(Observable)]))`, with `Observable` from `rxjs` |
| fetch | `shield.fetch(url, init)` |
| axios 1.x | `shield.axios(instance, axios.getAdapter)` (tested with an object of the same shape, **not with the real library**) |

**Session key.** The backend accepts a key only near a login (900 seconds). A login accepted on a `loginChallenge` route registers it at once, and again at each login on the
same page. After any other login (single sign-on, a second factor on another route), call `shield.session.start()`: it always registers again. When the login leaves the page
by a full load, await `start()` first. It rejects when the backend does not answer, so catch it: a failure there must not stop a login.

**One key for the whole browser profile.** Two shields, or two tabs, that sign for the first time together share one key: the shield takes turns with the Web Locks API. In a browser
without it, when the browser refuses the lock, or after 2 seconds behind another tab, the shield goes on without the turn: each could then make its own key, and the backend accepts
only the first. The wait counts in the `timeoutMs` of the request. `loadOrCreateSessionKey`, of `./session`, takes no turn: call it once per page.

**At the logout**, `shield.session.end()` cleans only what this page holds: it forgets that the key was registered and, with `{ forgetKey: true }`, deletes the local key. It
does not call the backend, and **it does not end the session or delete the key there**. Call it **after** the answer of your logout route: with `forgetKey` before a logout that is
itself a signed route, the shield makes another key, the backend refuses it far from a login, and the logout does not go out. Your backend does both when it ends the session. No browser route deletes the key, on
purpose: whoever stole the cookie could call it and get rid of the proof.

**The backend deletes the key only when the session stops being valid on the server.** With a stateless cookie or token (the default cookie of ASP.NET Core, without an
`ITicketStore`), a logout only cleans the browser, and a stolen copy still works. In that case do **not** delete the key at the logout: it goes away by itself after 90 days
without use, and the cookie must live less than that.

**Known limit.** Sentomaru does not tell a session that lost its key (90 days without use, revoked, erased) from one that never had a key. So an operation that needs the proof
must ask for the step-up when the session has no key, whatever the reason.

**Signing alone blocks nothing.** The backend has to check the proof of **each request** of a sensitive operation and ask for the step-up when it is missing or refused. The
policy condition `requiresWebSessionPossession` is not enough: it accepts any proof of the session in the last 15 minutes, so a stolen cookie passes right after the person
signed something.

When the backend refuses the key for being far from a login, the page gets the event `session-key-login-required`: ask the person to sign in again. The held request is not
repeated, and nothing is tried again until the next signed request or login.

**Relative addresses** are resolved as the browser does, against `document.baseURI`: `<base href>` counts.

**The backend needs the shield routes** (contract `web-shield-routes-v1`) under `basePath` (default `/api/sentomaru`), and the login challenge (contract
`web-login-challenge-v1`) on the login. Ask Sentomaru for the two contracts: they are not in this package. `Sentomaru.AspNetCore` does not have the shield routes yet.

Each protection is a function you import, so a bundler leaves out the ones you do not use.

| Bytes in your bundle | minified / gzip |
| --- | --- |
| the shield alone | 11,331 / 4,872 |
| with `automationHint` | 11,494 / 4,952 |
| with `signing` | 17,384 / 7,202 |
| with `loginChallenge` | 17,619 / 7,811 |
| with `stepUp` | 22,088 / 8,333 |
| with `domGuard` | 17,199 / 6,915 |
| the four of the example above and `ptBR` | 35,319 / 13,568 |
| everything and `ptBR` | 40,831 / 15,377 |

Only requests to `apiOrigin` (default: the page's origin) are touched.
A request is repeated at most once per protection.

**A wrong configuration throws** a `SentomaruShieldError` with the code `config-invalid` when the shield is created, and the text says which option: an `apiOrigin` without
`https://` or with a path, a route without a method or with an address in place of a path, a protection that was not called (`signing` in place of `signing({ ... })`). The
page must not start with a route it believes protected. After that, a failure of the shield is an event, or the rejection of that one request. With server rendering there is no
page origin: give `apiOrigin`.

**A route is matched exactly**: `/api/pay` does not match `/api/pay/`, `/API/pay` or `/api//pay`, even when your server accepts them. Those go out without the proof, and the
server is who refuses them. Write the paths as your page calls them; use `*` at the end or a RegExp for a family.

**In Angular, put the shield last** in `withInterceptors([...])`. An interceptor after it that changes the body or the address makes the signature wrong.

**Redirects.** A request on a protected route does not follow a redirect, not even to the same origin: the caller gets a `SentomaruShieldError` with the code
`redirect-refused`, and the event has the same name. The proof and the challenge answer are for the address they were sent to. This holds for `shield.fetch` and for Angular 20
or later with its fetch backend. `XMLHttpRequest` (Angular `withXhr()` and older versions, axios by default) follows by itself: there the request, with its signature, has
already reached the other address when the shield refuses the answer. **With a 307 or 308 so has its body**: in a login, the password. That is the browser's own behaviour, with or
without the shield. A lost connection is not a redirect: the caller gets the transport's own error. A challenge that comes from another address is never answered.

### API on another origin (CORS)

Before you turn the shield on, the API must answer the preflight with all of this. A missing item makes the **browser** refuse the request, with a `TypeError` and no event of the
shield. `automationHint()` alone adds a header to **every** request to the API, `GET` included.

| Response header | Value |
| --- | --- |
| `Access-Control-Allow-Origin` | the origin of the page, never `*` |
| `Access-Control-Allow-Credentials` | `true` |
| `Access-Control-Allow-Methods` | `GET, POST`, and the methods of your routes |
| `Access-Control-Allow-Headers` | `Content-Type, Content-Digest, Signature, Signature-Input, X-Sentomaru-Login-Challenge, Sentomaru-Client-Automation`, and the ones you give in `headers` |
| `Access-Control-Expose-Headers` | `Retry-After` |

By protection: `signing` needs `Content-Digest`, `Signature` and `Signature-Input`; `loginChallenge` needs `X-Sentomaru-Login-Challenge` and the exposed `Retry-After`;
`automationHint` needs `Sentomaru-Client-Automation`. The shield's own calls send JSON and credentials.

### APIs that authenticate by header

The shield's own calls (`/session/key`, `/session/nonce`, step-up, presence, report) do not go through the interceptors of your application. They send the cookies of the API
origin and nothing else of yours. When the API needs `Authorization` or a tenant header, give them by `headers`:

```js
createSentomaruShield({
  headers: () => ({ Authorization: `Bearer ${auth.token()}`, 'X-Tenant': auth.tenant() }),
  use: [ /* ... */ ],
});
```

The function is asked before **each** call, with `{ method, path }`, and may be async, so a renewed token is used at once. Its result goes only to `apiOrigin`, never to another
origin, and the calls refuse redirects. `undefined` and `null` values are left out; `Accept` and `Content-Type` stay the shield's. Requests of your page are not touched. The
value is in no event, error or console line of the shield: when the function fails or gives an invalid value, the reason is only `headers-failed`. On another origin (CORS), the
API must allow these headers.

`fetchImpl` is the other way: it replaces fetch for the shield's own calls and for `shield.fetch`. In Angular it can send them through `HttpClient`, and so through **your**
interceptors:

```ts
import { HttpClient, HttpErrorResponse } from '@angular/common/http';
import { catchError, firstValueFrom, of } from 'rxjs';

let http: HttpClient;
/** Call it at the start of the application: the shield is created before the injector. */
export const connectHttpClient = (client: HttpClient) => { http = client; };

/** `fetchImpl` over HttpClient: the shield's own calls go through YOUR interceptors. */
export const httpClientFetch: typeof fetch = async (input, init) => {
  const request = new Request(input, init);
  const { status, headers, body } = await firstValueFrom(http.request(request.method, request.url, {
    body: (await request.text()) || null, headers: Object.fromEntries(request.headers), observe: 'response', responseType: 'text',
    withCredentials: request.credentials === 'include',
  }).pipe(catchError((e: HttpErrorResponse) => of({ status: e.status, headers: e.headers, body: e.error as string }))));
  if (status === 0) throw new TypeError('network');
  return new Response(status === 204 ? null : body, { status, headers: { 'Content-Type': headers.get('Content-Type') ?? 'text/plain' } });
};
```

```ts
createSentomaruShield({ fetchImpl: httpClientFetch, use: [ /* ... */ ] });
bootstrapApplication(App, config).then(app => connectHttpClient(app.injector.get(HttpClient)));
```

Prefer `headers`. With `fetchImpl` you answer for what fetch did: `HttpClient` follows redirects, ignores `signal` and `keepalive`, and an interceptor that logs or retries now
sees these calls too.

### When a signature is not possible: `failClosed`

By default the request is **held**: it is not sent, the caller gets a `SentomaruSigningError` and the event `signing-failed` is given. With `failClosed: false` it is sent
**without the proof**, after the event `sent-unsigned`. Set it for all or per route, with a time limit of its own:

```js
signing({ timeoutMs: 10_000, routes: [
  { method: 'POST', path: '/api/pay' },
  { method: 'POST', path: '/api/pix-key', failClosed: false, timeoutMs: 1500 },
] })
```

- **Use `failClosed: false` while your server only observes** the signature. Holding a purchase then costs the person the purchase, for a proof that stops nobody yet.
- **Go back to the default when the server starts to refuse unsigned requests** on that route. Sending without the proof is then only a slower refusal.
- An unsigned request must be counted in the server as unproven, never as verified. The event is for your page; do not use it as evidence.
- `timeoutMs` covers the key, its registration, the nonce and the signature. The default is 10 seconds.

### Login challenge

When the backend answers `403 login-challenge-required`, the shield solves it and repeats the login once, with the same body. `work` makes each attempt cost processing; it
does not prove that there is a person. For a provider (`external`), give the function that returns its token: `loginChallenge({ routes, external: { turnstile: ({ siteKey, signal }) => token } })`.
The event `login-challenge-started` carries `cancel()`. A cancelled, late or unknown challenge gives the server's 403 to your page. A 429 is never repeated.

The login body stays in memory only until the repetition ends, and appears in no event or error of the shield. With axios, the error that **axios** throws has `config.data`:
do not log it.

By default the work runs on the page's thread, in slices of up to 8 ms, and needs nothing from your CSP. To run it in a worker, serve `sentomaru-web-work-worker.mjs` and
`sentomaru-web-work.mjs` from one folder of your origin, as JavaScript, and give the address: `loginChallenge({ routes, worker: '/assets/sentomaru-web-work-worker.mjs' })`.

| | Slices (default) | Worker |
| --- | --- | --- |
| CSP | nothing | `worker-src 'self'` (without the directive, browsers use `child-src`, then `script-src`) |
| Trusted Types | nothing | the name `sentomaru` in `trusted-types`; its policy accepts only that address |

When the worker cannot start, the shield uses the slices and gives the event `worker-unavailable`. It uses no `eval`, `blob:` or inline style.

Measured on one Mac, 100 challenges each, in slices. "CPU / 4" and "CPU / 6" are the CPU throttling of Chromium: a **simulation**, not a phone.

| | 15 bits: mean, p95, max | 16 bits: mean, p95, max |
| --- | --- | --- |
| Chromium | 14, 36, 61 ms | 25, 64, 111 ms |
| Chromium, CPU / 4 | 52, 132, 217 ms | 92, 244, 416 ms |
| Chromium, CPU / 6 | 77, 197, 328 ms | 144, 371, 623 ms |
| WebKit | 13, 34, 54 ms | 22, 62, 95 ms |

Each bit more doubles the time. At 20 bits, the most the contract allows, CPU / 6 would take about 2.3 seconds on average (calculated, not measured).

### Extra confirmation by passkey

`stepUp()` answers `401 challenge-required` (`step_up`) of the web policy filter of `Sentomaru.AspNetCore`: it asks the backend for a challenge bound to the summary **the
server** made of the held request, checks that binding before the prompt, and repeats the request once. `routes` defaults to the signed ones.

- The text comes from the server: your backend registers, per route, the function that writes it. Without one, the page gets `step-up-unavailable` with the reason
  `step-up-summary-missing`, and nothing is asked of the person.
- `review: ({ operation, text }) => boolean` shows the server's text before the prompt. Use it: the passkey window does not show the operation. Its button also gives the
  click some browsers want before a passkey prompt.
- `otherFactor` is asked only when the browser or the account has no passkey. Cancelling the passkey never leads to it.
- `shield.presence.register()` creates a passkey. Call it only from an explicit act of the person; the shield never does it by itself. See the next section.
- `shield.presence.approve({ operation, input })` gives `{ presence, text }` for a request that carries the presence with receipt.
- **Limit:** it proves that the passkey signed the text the server wrote. It does not prove that the person read it, and a script in your origin can ask for the same.

### Creating or replacing a passkey

A passkey belongs to the account and answers the extra confirmation in any session. If the cookie were enough to create one, whoever stole it would confirm their own operations.
So the backend asks for more than a recent login, and `register()` answers what it asks, each thing once:

| The backend sees | It wants | What the page does |
| --- | --- | --- |
| a session that has a key | the proof of the key, in both calls | nothing: with `signing` on, `register()` signs them |
| an account that already has a passkey | the confirmation with one of them | `review` shows the server's text, then the passkey window opens. `otherFactor` is **not** accepted here |
| an account without a passkey, always | the person proves who they are, for this act | give `stepUp({ reauthenticate })`: **without it, nobody creates the first passkey** |

```js
stepUp({
  // Asked only when the backend wants it. Return what your backend's own hook checks: a password, a code or a single-use token. null: the person gave up.
  reauthenticate: async ({ signal }) => askPasswordInYourOwnDialog(signal),
})
```

- The value goes in the body of that one call. It is in no event, error or console line of the shield. Your backend must not log it.
- **Your application counts the wrong attempts, in the same limit of the login.** Neither the adapter nor Sentomaru counts them: without that, this call is a place to try passwords
  without a limit.
- One accepted reauthentication is good for one registration, in the same session, for 300 seconds. It does not count as a recent login anywhere else.
- `register()` rejects with a `code`: `passkey-login-required` (sign in again), `passkey-proof-required`, `passkey-missing`, `passkey-reauth-required` (no `reauthenticate` given),
  `passkey-reauth-refused`, `passkey-reauth-unavailable` (the backend has no hook), `passkey-reauth-failed` (yours threw), `passkey-limit`, `signing-failed`.
- `register({ replace: true })`: the backend stops accepting the old ones only after it accepted the new one. On the same device, creating the new one may overwrite the old one **in the
  device** before the backend answers. If the call fails after that, the person may need another passkey, or the account recovery.
- An account that has a passkey opens two passkey windows in a row: the confirmation and the creation. Some browsers want a click for each; that was **not proven on a real Safari**.
- Tell the person by another channel, such as e-mail, when a passkey is added or removed. The backend adapter tells your application when it happens.

**Someone who lost every passkey** cannot confirm with one, and no call here goes around that. The way is the account recovery of your application: it checks who the person is by its own
means, ends the sessions, removes the passkeys from the server side and tells the person.

### Automation hint and DOM guard

`automationHint()` sends `Sentomaru-Client-Automation: 0|1` to the API origin: what the browser says of itself. A tool can hide it, so `0` clears nothing.

`domGuard()` reports the kind, tag and **origin** of what it sees outside `allowedOrigins`, once per page: never a field value, a path, a query or a cookie. It observes and
blocks nothing. It is off unless you import it; using it with real visitors is a privacy decision of yours.

DBSC needs nothing here: the browser registers and refreshes by headers, and gives no API to scripts.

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

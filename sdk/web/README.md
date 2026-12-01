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

`bodyForSigning` refuses `FormData`, `Blob` and `URLSearchParams` (their bytes are only known after the call). A stored value that is not a non-extractable P-256 pair is
replaced, never used. Clearing site data removes the key.

## Distribution (decision D-W4, 12/11/2026)

Distributed as an **npm package** with the **SRI documented per version** in [`SRI.json`](SRI.json). The package ships one file, `dist/sentomaru-web-signer.mjs`, which is the
source copied byte for byte (no minifier, no transform), so what you audit is what runs. To pin it in a page that loads the file from your own origin:

```html
<script type="module" src="/vendor/sentomaru-web-signer.mjs" integrity="sha384-…"></script>
```

Take the value for your version from `SRI.json` (or compute it: `openssl dgst -sha384 -binary sentomaru-web-signer.mjs | openssl base64 -A`, prefixed with `sha384-`). An SRI
entry of a released version is never edited; a changed file is a new version. `npm run check:sri` fails when the file and the documented value disagree.

## Not done here

Nothing is published: releasing is a manual step the owner authorises. `publishConfig.provenance` asks npm for a provenance statement when that release is made from CI. The
unit tests run in Node. The first real-browser run (Playwright Chromium and WebKit, 01/12/2026; Firefox not run) is recorded in
`docs/sdk/provas/web-navegador-real-2026-12-01.md` and is repeated with `npx playwright test --config verification/web_signer_browser/playwright.config.ts` from the
repository root; it is not in CI.

## Message for the end user (0.2.0)

When your backend blocks an operation, show the user a fixed text that says some critical operations are blocked until approval, without code, reason or detection detail (`contracts/sdk/user-message-v1.md`). Languages: `pt-BR`, `en`, `es` (resolved from the tag; anything else is `en`). Override per language if you want your own wording; a blank override is ignored.

```js
import { userMessage } from '@ebees/sentomaru-web';
userMessage('verification_denied', { locale: navigator.language });                        // default text
userMessage('verification_denied', { locale: 'es', overrides: { es: 'Su texto.' } });        // your text
```

Situations: `attestation_failed`, `verification_denied`, `challenge`, `defer`, `unavailable`, `enrollment_pending` (another value gives `null`). The signer itself shows nothing to the user and its behaviour is unchanged.

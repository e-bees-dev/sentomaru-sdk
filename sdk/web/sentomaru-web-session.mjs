// Sentomaru web channel, browser side: framework-free helpers around the signer (sentomaru-web-signer.mjs) for a page that signs some of its own API calls
// (plan 39, W2). Any HTTP layer can use them; the Angular HttpInterceptor of the consumer guide is one caller.
//
// What they do: keep ONE non-extractable P-256 key pair per browser profile in IndexedDB (the structured clone of a CryptoKey keeps `extractable: false`; the
// private bytes never reach JavaScript), give it a stable key id derived from the public key, decide which requests are signed (same origin, listed method and
// path), and sign one request with a fresh server nonce. What they do NOT do: talk to Sentomaru (the consumer's backend registers the public key and asks for the
// nonce with its workload credential), or protect against script running in the page's origin, which can also ask for a signature (limit of the webcrypto kind,
// contracts/web/web-request-signature-v1.md). A stored key is a convenience, not an identifier: clearing site data removes it and the next page load makes a new one.

import { generateSessionKey, exportPublicKey, signRequest, MAX_SIGNED_BODY_BYTES, SentomaruSigningError } from './sentomaru-web-signer.mjs';

export const DEFAULT_DATABASE = 'sentomaru-web';
export const STORE = 'session-keys';
const TOKEN = /^[A-Za-z0-9_.:-]{1,128}$/;

const request = req => new Promise((resolve, reject) => { req.onsuccess = () => resolve(req.result); req.onerror = () => reject(req.error); });

/**
 * A tiny key/value store over IndexedDB (one object store, out-of-line keys). Values are stored by structured clone, which keeps a CryptoKeyPair usable and
 * non-extractable. `indexedDB` defaults to the page's; pass another to test.
 */
export function indexedDbKeyStore({ indexedDB = globalThis.indexedDB, database = DEFAULT_DATABASE } = {}) {
  if (!indexedDB) throw new TypeError('IndexedDB is not available');
  let opened;
  const db = () => (opened ??= new Promise((resolve, reject) => {
    const open = indexedDB.open(database, 1);
    open.onupgradeneeded = () => open.result.createObjectStore(STORE);
    open.onsuccess = () => resolve(open.result);
    open.onerror = () => reject(open.error);
  }));
  const run = async (mode, fn) => {
    const tx = (await db()).transaction(STORE, mode);
    const done = new Promise((resolve, reject) => { tx.oncomplete = resolve; tx.onabort = tx.onerror = () => reject(tx.error); });
    const result = await request(fn(tx.objectStore(STORE)));
    await done;
    return result;
  };
  return {
    get: name => run('readonly', store => store.get(name)),
    put: (name, value) => run('readwrite', store => store.put(value, name)).then(() => undefined),
    delete: name => run('readwrite', store => store.delete(name)).then(() => undefined),
  };
}

/** True for a pair whose private key is an ECDSA P-256 signing key that cannot be exported, and whose public key can verify. */
export function isNonExtractableP256(pair) {
  const priv = pair?.privateKey, pub = pair?.publicKey;
  return !!priv && !!pub && priv.type === 'private' && priv.extractable === false && priv.algorithm?.name === 'ECDSA'
    && priv.algorithm?.namedCurve === 'P-256' && Array.isArray(priv.usages) && priv.usages.includes('sign') && pub.type === 'public';
}

/** Stable key id for a public key: `wk-` + the first 22 characters of base64url(SHA-256(SPKI)). Fits the profile's `[A-Za-z0-9_.:-]`. */
export async function keyIdFor(publicKeyBase64, subtle = globalThis.crypto.subtle) {
  const spki = Uint8Array.from(atob(publicKeyBase64), c => c.charCodeAt(0));
  const hash = new Uint8Array(await subtle.digest('SHA-256', spki));
  return 'wk-' + btoa(String.fromCharCode(...hash)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '').slice(0, 22);
}

/**
 * The key pair stored under `name`, or a new one stored there. A stored value that is not a non-extractable P-256 pair is replaced (never used).
 * Returns `{ keyPair, publicKey, keyId, created }`; `publicKey` (SPKI base64) and `keyId` are what the backend registers for the session.
 */
export async function loadOrCreateSessionKey({ store, name = 'session', generate = generateSessionKey, subtle = globalThis.crypto.subtle } = {}) {
  if (!store) throw new TypeError('a key store is required');
  let keyPair = await store.get(name);
  let created = false;
  if (!isNonExtractableP256(keyPair)) {
    keyPair = await generate(subtle);
    if (!isNonExtractableP256(keyPair)) throw new TypeError('the generated key pair is not a non-extractable P-256 pair');
    await store.put(name, keyPair);
    created = true;
  }
  const publicKey = await exportPublicKey(keyPair, subtle);
  return { keyPair, publicKey, keyId: await keyIdFor(publicKey, subtle), created };
}

/** Removes the stored pair (logout, "forget this browser"). The backend should also drop the registration (DELETE web/session-keys/{sessionRef}). */
export async function forgetSessionKey({ store, name = 'session' } = {}) {
  if (!store) throw new TypeError('a key store is required');
  await store.delete(name);
}

/**
 * Whether a request is to be signed. Only requests to `origin` (the page's own origin, by default) are ever signed, so a key is never used for a third party.
 * `rules` is a list of `{ method, path }` where `method` is an HTTP method (case-insensitive) or '*', and `path` is an exact path, a prefix ending in '*'
 * (`/api/documents/*`) or a RegExp tested against the path.
 */
export function matchSignedRoute(rules, { method, url, origin = globalThis.location?.origin }) {
  if (!Array.isArray(rules) || !origin) return false;
  let parsed;
  try { parsed = new URL(url, origin); } catch { return false; }
  if (parsed.origin !== new URL(origin).origin) return false;
  const verb = String(method).toUpperCase();
  return rules.some(rule => {
    if (!rule || (rule.method !== '*' && String(rule.method).toUpperCase() !== verb)) return false;
    if (rule.path instanceof RegExp) return rule.path.test(parsed.pathname);
    if (typeof rule.path !== 'string') return false;
    return rule.path.endsWith('*') ? parsed.pathname.startsWith(rule.path.slice(0, -1)) : parsed.pathname === rule.path;
  });
}

/**
 * The exact bytes to sign and the value to send, so both are the same (#621). A string is sent as is; a Uint8Array, ArrayBuffer or other ArrayBufferView as bytes;
 * null/undefined as an empty body; URLSearchParams as its `application/x-www-form-urlencoded` text (`toString()`, sent as that string with that content type);
 * a plain object or array as JSON.stringify (with `contentType: 'application/json'`). Refused with a {@link SentomaruSigningError}: FormData (the browser picks
 * the multipart boundary when it sends), Blob (read it first: `new Uint8Array(await blob.arrayBuffer())`), streams, and any body over 32 KiB
 * (MAX_SIGNED_BODY_BYTES, what the server forwards; for a larger upload sign `fileManifest(file)` instead).
 */
export function bodyForSigning(body) {
  const checked = result => {
    if (result.bytes.length > MAX_SIGNED_BODY_BYTES) throw new SentomaruSigningError('body-too-large', `the body has ${result.bytes.length} bytes; a signed request carries at most ${MAX_SIGNED_BODY_BYTES}`);
    return result;
  };
  if (body === null || body === undefined) return { bytes: new Uint8Array(0), send: null, contentType: null };
  if (typeof body === 'string') return checked({ bytes: new TextEncoder().encode(body), send: body, contentType: null });
  if (body instanceof Uint8Array) return checked({ bytes: body, send: body, contentType: null });
  if (body instanceof ArrayBuffer) return checked({ bytes: new Uint8Array(body), send: body, contentType: null });
  if (ArrayBuffer.isView(body)) { const bytes = new Uint8Array(body.buffer, body.byteOffset, body.byteLength); return checked({ bytes, send: bytes, contentType: null }); }
  if (typeof URLSearchParams !== 'undefined' && body instanceof URLSearchParams) {
    const text = body.toString();
    return checked({ bytes: new TextEncoder().encode(text), send: text, contentType: 'application/x-www-form-urlencoded;charset=UTF-8' });
  }
  const tag = Object.prototype.toString.call(body);
  if (tag === '[object Object]' || Array.isArray(body)) {
    const text = JSON.stringify(body);
    return checked({ bytes: new TextEncoder().encode(text), send: text, contentType: 'application/json' });
  }
  throw new SentomaruSigningError('unsignable-body', `this body type cannot be signed here (${tag}); send a string, bytes, URLSearchParams or a plain object (a FormData through createSentomaruFetch)`);
}

/**
 * A signer bound to one key: `sign({ method, url, body })` asks `fetchNonce()` for a fresh single-use nonce (your backend gets it from Sentomaru) and returns
 * `{ headers, send, contentType }`: the three signature headers, the body value to send and, for a plain object, the content type to set.
 * `url` must be absolute (resolve it against the page first). `now()` returns seconds since the epoch.
 */
export function createRequestSigner({ keyPair, keyId, fetchNonce, now = () => Math.floor(Date.now() / 1000), subtle = globalThis.crypto.subtle }) {
  if (!isNonExtractableP256(keyPair)) throw new TypeError('keyPair must be a non-extractable P-256 pair');
  if (!TOKEN.test(keyId ?? '')) throw new TypeError('keyId must match [A-Za-z0-9_.:-]{1,128}');
  if (typeof fetchNonce !== 'function') throw new TypeError('fetchNonce must be a function');
  return {
    async sign({ method, url, body }) {
      const { bytes, send, contentType } = bodyForSigning(body);
      const nonce = await fetchNonce();
      if (typeof nonce !== 'string' || !TOKEN.test(nonce)) throw new TypeError('the nonce is not in the profile format');
      const headers = await signRequest({ keyPair, keyId, nonce, method, url, body: bytes, created: now(), subtle });
      return { headers, send, contentType };
    },
  };
}

// WS-W W-05, browser side (contracts/web/web-request-signature-v1.md). Signs one HTTP request with a NON-EXTRACTABLE WebCrypto P-256 key, in the strict
// profile of RFC 9421 the server verifies (WebRequestSignatureVerifier). It uses only the platform's `crypto.subtle`; no primitive of ours.
//
// Limit, stated and not "solved": the key cannot be exported, but any script running in this page's origin can call `sign` with it. A signature proves the key
// signed THIS request with the server's nonce, not that the page's own code asked for it. Nothing here is persisted: the caller decides where the CryptoKeyPair
// lives (IndexedDB can store a non-extractable key; this module does not touch any storage, cookie or identifier).

const COMPONENTS = '("@method" "@authority" "@path" "@query" "content-digest")';
const TOKEN = /^[A-Za-z0-9_.:-]{1,128}$/;

const toBase64 = bytes => {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
};

/** Largest body a signed request may carry: what `SentomaruWebSession.ProofFrom` (ASP.NET Core) and the `web/session-proofs` route forward (32 KiB). */
export const MAX_SIGNED_BODY_BYTES = 32_768;

/**
 * Error for a body this package will not sign. `code` is `unsignable-body` (the exact bytes the browser sends are not known here: FormData through XHR or
 * Angular, a ReadableStream) or `body-too-large` (over {@link MAX_SIGNED_BODY_BYTES}). It is a TypeError, as in 1.0.0.
 */
export class SentomaruSigningError extends TypeError {
  constructor(code, message) { super(message); this.name = 'SentomaruSigningError'; this.code = code; }
}

const tooLarge = length => new SentomaruSigningError('body-too-large',
  `the body has ${length} bytes; a signed request carries at most ${MAX_SIGNED_BODY_BYTES} (sign a small JSON manifest with the file's SHA-256 instead, see fileManifest)`);

/**
 * The exact bytes the browser sends for `body`, for the RFC 9421 `Content-Digest` (W-B01, #621). Signs only what has ONE byte form:
 * empty (null/undefined), string (UTF-8), Uint8Array, ArrayBuffer and other ArrayBufferView, URLSearchParams (the `application/x-www-form-urlencoded`
 * serialization `fetch` sends, which is `toString()`), and Blob/File (its bytes; `fetch` sends them as they are).
 * FormData is REFUSED here (use encodeFormData or signFormData, 1.1.0): the multipart boundary is chosen by the browser when it sends, so no digest computed before can match the bytes the server reads.
 * To sign a FormData, build the `Request` first (`createSentomaruFetch` does it): its body bytes are then fixed and are the ones signed.
 * A body over {@link MAX_SIGNED_BODY_BYTES} is refused (`body-too-large`).
 */
export async function normalizeBodyBytes(body) {
  let bytes;
  if (body == null) bytes = new Uint8Array(0);
  else if (body instanceof Uint8Array) bytes = body;
  else if (typeof body === 'string') bytes = new TextEncoder().encode(body);
  else if (body instanceof ArrayBuffer) bytes = new Uint8Array(body);
  else if (ArrayBuffer.isView(body)) bytes = new Uint8Array(body.buffer, body.byteOffset, body.byteLength);
  else if (typeof URLSearchParams !== 'undefined' && body instanceof URLSearchParams) bytes = new TextEncoder().encode(body.toString());
  else if (typeof Blob !== 'undefined' && body instanceof Blob) {
    if (body.size > MAX_SIGNED_BODY_BYTES) throw tooLarge(body.size);
    bytes = new Uint8Array(await body.arrayBuffer());
  } else if (typeof FormData !== 'undefined' && body instanceof FormData) {
    throw new SentomaruSigningError('unsignable-body',
      'a FormData body cannot be signed before it is sent: the browser picks the multipart boundary. Use encodeFormData/signFormData (1.1.0) or createSentomaruFetch (they sign the bytes of the built Request), or send a Blob, URLSearchParams or JSON');
  } else {
    throw new SentomaruSigningError('unsignable-body', `this body type cannot be signed (${Object.prototype.toString.call(body)}); send a string, bytes, URLSearchParams or a Blob`);
  }
  if (bytes.length > MAX_SIGNED_BODY_BYTES) throw tooLarge(bytes.length);
  return bytes;
}

/**
 * For an upload over {@link MAX_SIGNED_BODY_BYTES}: a small JSON manifest `{ name, type, size, sha256 }` (sha256 in base64) of a Blob/File. Sign a request carrying
 * this manifest; your backend compares the SHA-256 of the bytes it then receives with the signed one. The file itself travels unsigned.
 */
export async function fileManifest(file, subtle = globalThis.crypto.subtle) {
  if (typeof Blob === 'undefined' || !(file instanceof Blob)) throw new TypeError('fileManifest takes a Blob or File');
  const hash = new Uint8Array(await subtle.digest('SHA-256', await file.arrayBuffer()));
  return { name: typeof file.name === 'string' ? file.name : '', type: file.type || '', size: file.size, sha256: toBase64(hash) };
}

/**
 * 1.1.0 (W-B01, #631): the bytes the browser sends for a FormData, taken from the fixed serialization of a `Request` built around it (the multipart boundary is
 * chosen there, once). Returns `{ bytes, contentType }`: send EXACTLY those bytes with that `Content-Type`, and never rebuild the FormData into a second body, since
 * a second serialization has another random boundary and the signed digest would not match. Over {@link MAX_SIGNED_BODY_BYTES} it is refused (`body-too-large`).
 */
export async function encodeFormData(formData, RequestImpl = globalThis.Request) {
  if (typeof FormData === 'undefined' || !(formData instanceof FormData)) throw new TypeError('encodeFormData takes a FormData');
  if (typeof RequestImpl !== 'function') throw new TypeError('a Request constructor is required');
  const request = new RequestImpl('https://sentomaru.invalid/', { method: 'POST', body: formData });
  const contentType = request.headers.get('content-type');
  if (!contentType || !/^multipart\/form-data;\s*boundary=/i.test(contentType)) {
    throw new SentomaruSigningError('unsignable-body', 'the platform did not give a multipart boundary for the FormData');
  }
  const bytes = await normalizeBodyBytes(new Uint8Array(await request.arrayBuffer()));
  return { bytes, contentType };
}

/** A new session key pair. `extractable: false` makes `exportKey` fail for the private key; the public key is exported by `exportPublicKey`. */
export async function generateSessionKey(subtle = globalThis.crypto.subtle) {
  return subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
}

/** SubjectPublicKeyInfo (DER) of the public key, as base64: what the server stores at registration. */
export async function exportPublicKey(keyPair, subtle = globalThis.crypto.subtle) {
  return toBase64(new Uint8Array(await subtle.exportKey('spki', keyPair.publicKey)));
}

/**
 * Returns the three header values to send: `Content-Digest`, `Signature-Input` and `Signature`.
 * `url` is the absolute URL the browser will request; `nonce` is the one the server issued for this signature; `created` is seconds since the epoch.
 */
export async function signRequest({ keyPair, keyId, nonce, method, url, body = new Uint8Array(0), created = Math.floor(Date.now() / 1000), subtle = globalThis.crypto.subtle }) {
  if (!TOKEN.test(keyId) || !TOKEN.test(nonce)) throw new TypeError('keyId and nonce must match [A-Za-z0-9_.:-]{1,128}');
  if (!Number.isSafeInteger(created) || created < 0) throw new TypeError('created must be a non-negative integer');
  const bytes = await normalizeBodyBytes(body);
  const parsed = new URL(url);
  const digest = `sha-256=:${toBase64(new Uint8Array(await subtle.digest('SHA-256', bytes)))}:`;
  const parameters = `${COMPONENTS};created=${created};keyid="${keyId}";nonce="${nonce}";alg="ecdsa-p256-sha256"`;
  const base = [
    `"@method": ${method.toUpperCase()}`,
    `"@authority": ${parsed.host}`,
    `"@path": ${parsed.pathname}`,
    `"@query": ?${parsed.search.startsWith('?') ? parsed.search.slice(1) : ''}`,
    `"content-digest": ${digest}`,
    `"@signature-params": ${parameters}`,
  ].join('\n');
  const signature = new Uint8Array(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, keyPair.privateKey, new TextEncoder().encode(base)));
  return { 'Content-Digest': digest, 'Signature-Input': `sen=${parameters}`, Signature: `sen=:${toBase64(signature)}:` };
}

// sdk-user-message-v1 (contracts/sdk/user-message-v1.md): the default text an end user reads when an operation is blocked. Fixed text, no code, reason or detection
// detail; the host may override it per language. It changes no signing behaviour.
export const BLOCKED_MESSAGE_KEY = 'critical_operations_blocked';
export const DEFAULT_MESSAGES = Object.freeze({
  'pt-BR': 'Algumas operações críticas estão bloqueadas até a aprovação. Tente novamente mais tarde ou fale com o suporte.',
  en: 'Some critical operations are blocked until approval. Please try again later or contact support.',
  es: 'Algunas operaciones críticas están bloqueadas hasta su aprobación. Inténtelo de nuevo más tarde o póngase en contacto con el soporte.',
});
export const SITUATIONS = Object.freeze(['attestation_failed', 'verification_denied', 'challenge', 'defer', 'unavailable', 'enrollment_pending']);

/** `pt*` is `pt-BR`, `es*` is `es`, anything else (or empty/absent) is `en`. */
export function resolveLocale(tag) {
  const primary = String(tag ?? '').trim().replace(/_/g, '-').toLowerCase().split('-')[0];
  return primary === 'pt' ? 'pt-BR' : primary === 'es' ? 'es' : 'en';
}

/**
 * The text for a blocked `situation` (one of SITUATIONS; any other value gives null). `locale` defaults to the browser language; `overrides` maps a resolved
 * language to the host's own text, used when it is not blank.
 */
export function userMessage(situation, { locale = globalThis.navigator?.language, overrides } = {}) {
  if (!SITUATIONS.includes(situation)) return null;
  const resolved = resolveLocale(locale);
  const own = overrides?.[resolved];
  return typeof own === 'string' && own.trim() !== '' ? own.trim() : DEFAULT_MESSAGES[resolved];
}

/**
 * 1.1.0 (#631): signs a FormData over the multipart bytes already built. Returns `{ body, contentType, headers }`: send `body` (Uint8Array) as the request body and
 * put every entry of `headers` on the request (it includes `Content-Type`, with the boundary the bytes use). `method` defaults to POST.
 */
export async function signFormData({ formData, RequestImpl, method = 'POST', ...rest }) {
  const { bytes, contentType } = await encodeFormData(formData, RequestImpl);
  const signed = await signRequest({ ...rest, method, body: bytes });
  return { body: bytes, contentType, headers: { ...signed, 'Content-Type': contentType } };
}

/**
 * 1.1.0 (#631): signs an upload of a Blob/File (up to {@link MAX_SIGNED_BODY_BYTES}) over its bytes. Returns `{ body, contentType, headers }` like
 * {@link signFormData}; `Content-Type` is the file's type, or `application/octet-stream`. Bigger files: sign a request carrying `fileManifest(file)`.
 */
export async function signUpload({ file, method = 'PUT', ...rest }) {
  if (typeof Blob === 'undefined' || !(file instanceof Blob)) throw new TypeError('signUpload takes a Blob or File');
  const bytes = await normalizeBodyBytes(file);
  const contentType = file.type || 'application/octet-stream';
  const signed = await signRequest({ ...rest, method, body: bytes });
  return { body: bytes, contentType, headers: { ...signed, 'Content-Type': contentType } };
}

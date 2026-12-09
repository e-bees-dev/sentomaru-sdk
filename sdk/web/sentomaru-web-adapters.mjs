// Plano 46 / W-B01 (#600, corrected in #621): zero-dependency framework adapters for @ebees/sentomaru-web.
// A signed `fetch` for React, Next.js or a plain SPA, and an Angular `HttpInterceptorFn`. All signing goes through `./sentomaru-web-signer.mjs`
// (non-extractable WebCrypto P-256, strict RFC 9421 profile).
//
// Rules shared by both (#621): the digest is computed over the bytes that are actually sent; a request that should be signed and cannot be is NOT sent
// unsigned unless the integrator turned `failClosed` off AND gave `onUnsigned`, which is told why (so an unsigned send is always on record).

import { signRequest, normalizeBodyBytes, SentomaruSigningError, MAX_SIGNED_BODY_BYTES } from './sentomaru-web-signer.mjs';

const DEFAULT_PROTECTED_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

/** The 401 body Sentomaru.AspNetCore answers for a `challenge` of kind `step_up` (SentomaruApiError: `code`, `challengeKind`). */
export const STEP_UP_ERROR_CODE = 'challenge-required';
export const STEP_UP_KIND = 'step_up';

function shouldSign(method, url, match) {
  const upper = String(method || 'GET').toUpperCase();
  if (typeof match === 'function') return Boolean(match(upper, url));
  if (match instanceof RegExp) return match.test(url);
  return DEFAULT_PROTECTED_METHODS.has(upper);
}

function unsignedPolicy(failClosed, onUnsigned) {
  if (failClosed === false && typeof onUnsigned !== 'function') {
    throw new TypeError('failClosed: false needs onUnsigned(reason, { method, url }): an unsigned send of a protected request must be recorded');
  }
}

const noMaterial = () => new SentomaruSigningError('no-proof-material', 'getProofMaterial returned no { keyPair, keyId, nonce }: the request was not sent');
const asSigningError = error => error instanceof SentomaruSigningError ? error : new SentomaruSigningError('signing-failed', `the request could not be signed: ${error?.message ?? error}`);

/**
 * True when `response` is the structured step-up answer: HTTP 401 with a JSON body whose `code` is `challenge-required` and `challengeKind` is `step_up`
 * (what Sentomaru.AspNetCore writes). A 401 for another reason, or a body that is not that JSON, is not a step-up.
 */
export async function isStepUpResponse(response) {
  if (!response || response.status !== 401 || typeof response.clone !== 'function') return false;
  const type = response.headers?.get?.('content-type') ?? '';
  if (!/^application\/(problem\+)?json\b/i.test(type)) return false;
  try {
    const body = await response.clone().json();
    return body?.code === STEP_UP_ERROR_CODE && body?.challengeKind === STEP_UP_KIND;
  } catch {
    return false;
  }
}

/**
 * A signed `fetch` for React, Next.js or a plain SPA (#621).
 * - The request is built first (`new Request(input, init)`, also when `input` is a Request with its own body), and the digest covers ITS body bytes: a string,
 *   JSON, URLSearchParams, Blob and also FormData (once built, its multipart bytes are fixed), up to 32 KiB (`MAX_SIGNED_BODY_BYTES`).
 * - `getProofMaterial({ method, url })` gives `{ keyPair, keyId, nonce, created? }` for each attempt (a nonce is single-use).
 * - A step-up answer (see {@link isStepUpResponse}) calls `onStepUp(response)`; with `retryAfterStepUp: true` the request is signed again with fresh material
 *   and sent once more, unless `onStepUp` returned `false`.
 * - `failClosed` (default true): when signing is impossible the promise rejects with a {@link SentomaruSigningError} and nothing is sent. With `failClosed: false`
 *   the request is sent unsigned and `onUnsigned(reason, { method, url })` is called first (required).
 */
export function createSentomaruFetch({
  getProofMaterial,
  fetchImpl = globalThis.fetch,
  RequestImpl = globalThis.Request,
  baseOrigin = globalThis.location?.origin ?? 'https://localhost',
  match,
  onStepUp,
  retryAfterStepUp = false,
  failClosed = true,
  onUnsigned,
  subtle = globalThis.crypto.subtle,
}) {
  if (typeof getProofMaterial !== 'function') throw new TypeError('getProofMaterial must be a function');
  if (typeof fetchImpl !== 'function') throw new TypeError('fetchImpl must be a function');
  if (typeof RequestImpl !== 'function') throw new TypeError('a Request constructor is required');
  unsignedPolicy(failClosed, onUnsigned);

  return async function sentomaruFetch(input, init = undefined) {
    const request = input instanceof RequestImpl ? new RequestImpl(input, init) : new RequestImpl(new URL(String(input?.url ?? input), baseOrigin), init);
    const method = request.method.toUpperCase();
    const url = request.url;
    if (!shouldSign(method, url, match)) return fetchImpl(request);

    const unsigned = async error => {
      if (failClosed !== false) throw error;
      await onUnsigned(error.code ?? 'signing-failed', { method, url });
      return fetchImpl(request);
    };

    let bytes;
    try {
      bytes = await normalizeBodyBytes(new Uint8Array(await request.clone().arrayBuffer()));
    } catch (error) {
      return unsigned(asSigningError(error));
    }

    const attempt = async () => {
      const material = await getProofMaterial({ method, url });
      if (!material?.keyPair || !material?.keyId || !material?.nonce) return null;
      const signed = await signRequest({ keyPair: material.keyPair, keyId: material.keyId, nonce: material.nonce, method, url, body: bytes, created: material.created, subtle });
      const headers = new Headers(request.headers);
      for (const [name, value] of Object.entries(signed)) headers.set(name, value);
      return fetchImpl(new RequestImpl(request.url, {
        method, headers, body: method === 'GET' || method === 'HEAD' ? undefined : bytes, credentials: request.credentials, mode: request.mode, cache: request.cache,
        redirect: request.redirect, referrerPolicy: request.referrerPolicy, integrity: request.integrity, keepalive: request.keepalive, signal: request.signal,
      }));
    };

    let response;
    try {
      response = await attempt();
    } catch (error) {
      return unsigned(asSigningError(error));
    }
    if (response === null) return unsigned(noMaterial());

    if (typeof onStepUp === 'function' && await isStepUpResponse(response)) {
      const decision = await onStepUp(response);
      if (retryAfterStepUp && decision !== false) {
        const again = await attempt();
        if (again === null) return unsigned(noMaterial());
        response = again;
      }
    }
    return response;
  };
}

/** The value Angular's HttpClient sends for `req.body` (HttpRequest.serializeBody when present; otherwise the same rules). */
function angularBody(req) {
  if (typeof req.serializeBody === 'function') return req.serializeBody();
  const body = req.body;
  if (body == null) return null;
  if (typeof body === 'string' || body instanceof ArrayBuffer || ArrayBuffer.isView(body)) return body;
  if (typeof URLSearchParams !== 'undefined' && body instanceof URLSearchParams) return body;
  if (typeof Blob !== 'undefined' && body instanceof Blob) return body;
  if (typeof FormData !== 'undefined' && body instanceof FormData) return body;
  if (typeof body === 'object' || typeof body === 'boolean' || typeof body === 'number') return JSON.stringify(body);
  return String(body);
}

/**
 * An Angular functional interceptor (`HttpInterceptorFn`, #621): it returns an Observable, as Angular requires. The package has no dependency, so the two RxJS
 * functions come from your app: `createAngularInterceptor({ rx: { from, switchMap }, getProofMaterial })` with `import { from, switchMap } from 'rxjs'`.
 * The digest covers the value HttpClient sends (`HttpRequest.serializeBody()`): JSON, string, bytes, URLSearchParams, HttpParams and Blob. A FormData body cannot be
 * signed here (the browser picks the multipart boundary): with `failClosed` (default) the Observable errors with a {@link SentomaruSigningError} and nothing is
 * sent; with `failClosed: false` the request goes unsigned after `onUnsigned(reason, { method, url })`. Same for missing proof material.
 */
export function createAngularInterceptor({
  getProofMaterial,
  rx,
  baseOrigin = globalThis.location?.origin ?? 'https://localhost',
  match,
  failClosed = true,
  onUnsigned,
  subtle = globalThis.crypto.subtle,
}) {
  if (typeof getProofMaterial !== 'function') throw new TypeError('getProofMaterial must be a function');
  if (typeof rx?.from !== 'function' || typeof rx?.switchMap !== 'function') {
    throw new TypeError("rx must be { from, switchMap } from 'rxjs': an HttpInterceptorFn returns an Observable");
  }
  unsignedPolicy(failClosed, onUnsigned);

  const prepare = async (req, method, url) => {
    try {
      const bytes = await normalizeBodyBytes(angularBody(req));
      const material = await getProofMaterial({ method, url });
      if (!material?.keyPair || !material?.keyId || !material?.nonce) throw noMaterial();
      const signed = await signRequest({ keyPair: material.keyPair, keyId: material.keyId, nonce: material.nonce, method, url, body: bytes, created: material.created, subtle });
      return req.clone({ setHeaders: signed });
    } catch (error) {
      const failure = asSigningError(error);
      if (failClosed !== false) throw failure;
      await onUnsigned(failure.code, { method, url });
      return req;
    }
  };

  return function sentomaruAngularInterceptor(req, next) {
    const url = new URL(req.urlWithParams ?? req.url, baseOrigin).toString();
    const method = String(req.method ?? 'GET').toUpperCase();
    if (!shouldSign(method, url, match)) return next(req);
    // Lazy like any Observable: the proof material is asked for and the request signed only when HttpClient subscribes.
    return rx.from(Promise.resolve(req)).pipe(rx.switchMap(r => rx.from(prepare(r, method, url))), rx.switchMap(signed => next(signed)));
  };
}

export { MAX_SIGNED_BODY_BYTES };

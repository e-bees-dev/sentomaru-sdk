// Plano 46 / W-B03 (#602, #626) + W-B12 (#608): transactional Web Presence (challenge binding, the WebAuthn ceremonies through navigator.credentials, a
// feature-detection probe) and the step-up orchestrator. Zero dependencies; body normalization from `./sentomaru-web-signer.mjs`. No storage, no cookie,
// no identifier: only the platform API. Nothing is verified here; the Sentomaru server verifies.

import { normalizeBodyBytes } from './sentomaru-web-signer.mjs';

const toBase64Url = bytes => {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};

const REF = /^[A-Za-z0-9._:-]{1,128}$/;
const OPERATION = /^[a-z0-9._-]{1,64}$/;
const SLUG = /^[a-z0-9][a-z0-9-]{0,62}$/;
const B64URL = /^[A-Za-z0-9_-]+$/;
const canonical = (text, length) =>
  typeof text === 'string' && B64URL.test(text) && text.length === Math.ceil((length * 4) / 3) &&
  (() => { try { const bin = atob(text.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (text.length % 4)) % 4)); return bin.length === length && toBase64Url(Uint8Array.from(bin, c => c.charCodeAt(0))) === text; } catch { return false; } })();

/**
 * The transactional presence challenge of contracts/web/web-presence-v1.md section 2 (W-B03, #602): SHA-256 over seven LF-separated UTF-8 lines
 * (`sentomaru-web-presence-v1`, nonce, `<org>/<app>/<env>`, subjectRef, operation, operationId, payloadDigest), the same bytes the server issues from
 * `POST …/web/presence-challenges`. The server is the one that issues the challenge; this lets the page check that the challenge it is about to sign
 * is bound to the operation and the exact bytes it shows (compare `challengeBase64Url` with the server's `challenge`). `payloadDigest` is computed here
 * over `payload` (the exact bytes executed, never a re-serialized object) unless given. Any input out of its closed format throws, as the server refuses it.
 * Returns `{ payloadDigestBase64Url, challengeBytes, challengeBase64Url }`.
 */
export async function buildTransactionalPresenceChallenge({
  scope,
  subjectRef,
  operation,
  operationId,
  nonce,
  payload = new Uint8Array(0),
  payloadDigest,
  subtle = globalThis.crypto.subtle,
}) {
  const scopeText = typeof scope === 'string' ? scope : scope && `${scope.organization}/${scope.app}/${scope.environment}`;
  const parts = typeof scopeText === 'string' ? scopeText.split('/') : [];
  if (parts.length !== 3 || !parts.every(p => SLUG.test(p))) throw new TypeError('scope must be <org>/<app>/<env>');
  if (!REF.test(subjectRef ?? '') || !REF.test(operationId ?? '')) throw new TypeError('subjectRef and operationId must be [A-Za-z0-9._:-]{1,128}');
  if (!OPERATION.test(operation ?? '')) throw new TypeError('operation must be [a-z0-9._-]{1,64}');
  if (!canonical(nonce, 16)) throw new TypeError('nonce must be 16 bytes in canonical base64url');
  let payloadDigestBase64Url = payloadDigest;
  if (payloadDigestBase64Url === undefined) {
    const bodyBytes = await normalizeBodyBytes(payload);
    payloadDigestBase64Url = toBase64Url(new Uint8Array(await subtle.digest('SHA-256', bodyBytes)));
  }
  if (!canonical(payloadDigestBase64Url, 32)) throw new TypeError('payloadDigest must be a SHA-256 in canonical base64url');
  const preimage = new TextEncoder().encode(
    ['sentomaru-web-presence-v1', nonce, scopeText, subjectRef, operation, operationId, payloadDigestBase64Url].join('\n'));
  const challengeBytes = new Uint8Array(await subtle.digest('SHA-256', preimage));
  return {
    payloadDigestBase64Url,
    challengeBytes,
    challengeBase64Url: toBase64Url(challengeBytes),
  };
}

/**
 * Plug-and-play `step_up` orchestrator (W-B12): tries configured handlers in order
 * (`webauthn` -> `turnstile` -> `pow`) and returns the first resolved proof token.
 */
export function createStepUpOrchestrator({ resolveWebAuthn, resolveTurnstile, resolvePow } = {}) {
  const chain = [
    ['webauthn', resolveWebAuthn],
    ['turnstile', resolveTurnstile],
    ['pow', resolvePow],
  ].filter(([, fn]) => typeof fn === 'function');

  return async function resolveStepUp(context = {}) {
    for (const [method, handler] of chain) {
      try {
        const token = await handler(context);
        if (token) return { resolved: true, method, token };
      } catch {
        // fall through to next configured step-up method
      }
    }
    return { resolved: false, method: null, token: null };
  };
}

/**
 * Capability probe (W-B01 #600, made honest in #627 item 4): feature detection only, no storage touched, no prompt, no User-Agent read.
 * `dbscHeaderSupported` is always `null`: Device Bound Session Credentials have no script-visible API (the browser answers the server's
 * `Secure-Session-Registration` header by itself), so a page cannot know whether they will run; only the server sees a registration arrive.
 * Earlier versions guessed it from the brand list of `navigator.userAgentData`, which says nothing about the feature, the platform key or a policy that
 * turns it off. For passkeys, `probePresenceSupport` asks the browser itself (asynchronous).
 */
export function probeBrowserCapabilities(env = globalThis) {
  const hasWebCrypto = Boolean(env?.crypto?.subtle && typeof env.crypto.subtle.generateKey === 'function');
  const hasIndexedDb = Boolean(env?.indexedDB && typeof env.indexedDB.open === 'function');
  const hasWebAuthn = Boolean(env?.PublicKeyCredential && typeof env?.navigator?.credentials?.get === 'function'
    && typeof env.navigator.credentials.create === 'function');

  let tier = 'fallback-only';
  if (hasWebCrypto && hasIndexedDb && hasWebAuthn) tier = 'full-bound';
  else if (hasWebCrypto && hasIndexedDb) tier = 'signer-only';

  return {
    webCryptoP256: hasWebCrypto,
    indexedDb: hasIndexedDb,
    webAuthn: hasWebAuthn,
    dbscHeaderSupported: null,
    tier,
  };
}

/**
 * What the browser itself says about passkeys (#626, #627 item 4), without a prompt: `webAuthn` (the API is there), `userVerifyingPlatformAuthenticator`
 * (`PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()`) and `clientCapabilities` (`PublicKeyCredential.getClientCapabilities()`, where the
 * browser has it). An answer the browser does not give, or a call that throws, is `null` (unknown), never `false` and never `true`.
 */
export async function probePresenceSupport(env = globalThis) {
  const PKC = env?.PublicKeyCredential;
  const webAuthn = Boolean(PKC && typeof env?.navigator?.credentials?.get === 'function' && typeof env.navigator.credentials.create === 'function');
  const ask = async fn => {
    if (!webAuthn || typeof fn !== 'function') return null;
    try { return await fn.call(PKC); } catch { return null; }
  };
  const uvpa = await ask(PKC?.isUserVerifyingPlatformAuthenticatorAvailable);
  const caps = await ask(PKC?.getClientCapabilities);
  return {
    webAuthn,
    userVerifyingPlatformAuthenticator: typeof uvpa === 'boolean' ? uvpa : null,
    clientCapabilities: caps && typeof caps === 'object' ? { ...caps } : null,
  };
}

/** Closed codes of SentomaruPresenceError. Every one is recoverable by the page (offer another way or ask again); nothing is retried here. */
export const PRESENCE_ERROR_CODES = Object.freeze(['unsupported', 'not-allowed', 'security', 'invalid-state', 'aborted', 'challenge-mismatch', 'invalid-input', 'malformed-response', 'failed']);

/** A presence ceremony that did not give a usable credential or assertion. `code` is one of PRESENCE_ERROR_CODES; `cause` keeps the browser's error. */
export class SentomaruPresenceError extends Error {
  constructor(code, message, options) {
    super(message, options);
    this.name = 'SentomaruPresenceError';
    this.code = code;
  }
}

const DOM_ERRORS = { NotAllowedError: 'not-allowed', SecurityError: 'security', InvalidStateError: 'invalid-state', AbortError: 'aborted' };

const fail = (code, message, cause) => new SentomaruPresenceError(code, message, cause === undefined ? undefined : { cause });

const fromBase64Url = (text, what) => {
  if (typeof text !== 'string' || !B64URL.test(text) || text.length % 4 === 1) throw fail('invalid-input', `${what} must be base64url`);
  const bin = atob(text.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (text.length % 4)) % 4));
  return Uint8Array.from(bin, c => c.charCodeAt(0));
};

const bytesOf = (value, what) => {
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  throw fail('malformed-response', `${what} is not a buffer`);
};

const RP_ID = /^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/;
const VERIFICATION = new Set(['required', 'preferred', 'discouraged']);

function platform(credentials, PublicKeyCredentialImpl, method) {
  if (!PublicKeyCredentialImpl || !credentials || typeof credentials[method] !== 'function') throw fail('unsupported', 'this browser has no WebAuthn');
  return credentials;
}

async function ceremony(credentials, method, options) {
  let credential;
  try {
    credential = await credentials[method](options); // nosemgrep: unsafe-dynamic-method -- method é 'create' ou 'get', fixado pelas duas chamadas internas de platform(); nunca vem do chamador
  } catch (error) {
    throw fail(DOM_ERRORS[error?.name] ?? 'failed', `navigator.credentials.${method} failed`, error);
  }
  if (!credential || credential.type !== 'public-key' || !credential.response) throw fail('malformed-response', 'no public-key credential');
  return credential;
}

/**
 * Creation ceremony of a presence credential (#626, contracts/web/web-presence-v1.md section 5): calls `navigator.credentials.create` with
 * `attestation: "none"`, `residentKey: "preferred"` and algorithms ES256 (-7) then RS256 (-257), over the registration `challenge` the server issued
 * (`POST …/web/presence-credentials/challenges`). `userHandle` is an opaque value the consumer's backend makes (1 to 64 bytes, never an e-mail or
 * a document number); `userName` stays with the browser and the authenticator. Returns `{ rpId, credentialId, clientDataJson, attestationObject }`
 * in base64url: the backend adds `subjectRef` and its own `origins` and posts them to `POST …/web/presence-credentials`. Nothing is verified here:
 * the server checks the ceremony. A cancel, a missing API or a refusal throws SentomaruPresenceError; nothing is retried.
 */
export async function createPresenceCredential({
  challenge, rpId, rpName, userHandle, userName, userDisplayName, userVerification = 'required', excludeCredentialIds = [], timeout, signal,
  credentials = globalThis.navigator?.credentials, PublicKeyCredentialImpl = globalThis.PublicKeyCredential,
} = {}) {
  const api = platform(credentials, PublicKeyCredentialImpl, 'create');
  const challengeBytes = fromBase64Url(challenge, 'challenge');
  if (challengeBytes.length !== 32) throw fail('invalid-input', 'challenge must be 32 bytes');
  if (!RP_ID.test(rpId ?? '')) throw fail('invalid-input', 'rpId must be a lower-case host name'); // nosemgrep: detect-redos -- limite de 253 caracteres no início da expressão e cada rótulo termina em ponto literal; medido linear no V8 (integrations/node/test/redos.test.js)
  if (typeof rpName !== 'string' || rpName.length === 0 || typeof userName !== 'string' || userName.length === 0) throw fail('invalid-input', 'rpName and userName are required');
  const handle = ArrayBuffer.isView(userHandle) || userHandle instanceof ArrayBuffer ? bytesOf(userHandle, 'userHandle') : null;
  if (!handle || handle.length < 1 || handle.length > 64) throw fail('invalid-input', 'userHandle must be 1 to 64 opaque bytes');
  if (!VERIFICATION.has(userVerification)) throw fail('invalid-input', 'userVerification must be required, preferred or discouraged');
  const publicKey = {
    challenge: challengeBytes,
    rp: { id: rpId, name: rpName },
    user: { id: handle, name: userName, displayName: userDisplayName ?? userName },
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
    attestation: 'none',
    authenticatorSelection: { residentKey: 'preferred', userVerification },
    excludeCredentials: excludeCredentialIds.map(id => ({ type: 'public-key', id: fromBase64Url(id, 'excludeCredentialIds') })),
  };
  if (timeout !== undefined) publicKey.timeout = timeout;
  const credential = await ceremony(api, 'create', signal ? { publicKey, signal } : { publicKey });
  const r = credential.response;
  return {
    rpId,
    credentialId: toBase64Url(bytesOf(credential.rawId, 'rawId')),
    clientDataJson: toBase64Url(bytesOf(r.clientDataJSON, 'clientDataJSON')),
    attestationObject: toBase64Url(bytesOf(r.attestationObject, 'attestationObject')),
  };
}

/**
 * Assertion ceremony of a transactional presence (#626, contracts/web/web-presence-v1.md sections 2 and 6): calls `navigator.credentials.get` over the
 * `challenge` of `POST …/web/presence-challenges`. With `binding` (`{scope, subjectRef, operation, operationId, nonce, payload | payloadDigest}`, what the
 * page shows and is about to execute) the challenge is first recomputed with buildTransactionalPresenceChallenge and a different one throws
 * `challenge-mismatch` before any prompt: the person is never asked to approve an operation other than the one on screen. Returns
 * `{ credentialId, clientDataJson, authenticatorData, signature }` in base64url (and, with `binding`, its `subjectRef`, `operationId`, `payloadDigest`
 * and `nonce`): the `presence` member of the v2 evaluation without `origins`, which the backend declares. Never returns `userHandle`, and says nothing
 * about user verification: the server reads the UV flag from the signed bytes and decides.
 */
export async function getPresenceAssertion({
  challenge, rpId, allowCredentialIds = [], userVerification = 'required', binding, timeout, signal,
  credentials = globalThis.navigator?.credentials, PublicKeyCredentialImpl = globalThis.PublicKeyCredential, subtle = globalThis.crypto?.subtle,
} = {}) {
  const api = platform(credentials, PublicKeyCredentialImpl, 'get');
  const challengeBytes = fromBase64Url(challenge, 'challenge');
  if (challengeBytes.length !== 32) throw fail('invalid-input', 'challenge must be 32 bytes');
  if (!RP_ID.test(rpId ?? '')) throw fail('invalid-input', 'rpId must be a lower-case host name'); // nosemgrep: detect-redos -- limite de 253 caracteres no início da expressão e cada rótulo termina em ponto literal; medido linear no V8 (integrations/node/test/redos.test.js)
  if (!VERIFICATION.has(userVerification)) throw fail('invalid-input', 'userVerification must be required, preferred or discouraged');
  let bound = null;
  if (binding !== undefined) {
    let built;
    try {
      built = await buildTransactionalPresenceChallenge({ ...binding, subtle });
    } catch (error) {
      throw fail('invalid-input', 'binding is out of its format', error);
    }
    if (built.challengeBase64Url !== challenge) throw fail('challenge-mismatch', 'the challenge is not bound to this operation and payload');
    bound = { subjectRef: binding.subjectRef, operationId: binding.operationId, payloadDigest: built.payloadDigestBase64Url, nonce: binding.nonce };
  }
  const publicKey = {
    challenge: challengeBytes,
    rpId,
    allowCredentials: allowCredentialIds.map(id => ({ type: 'public-key', id: fromBase64Url(id, 'allowCredentialIds') })),
    userVerification,
  };
  if (timeout !== undefined) publicKey.timeout = timeout;
  const credential = await ceremony(api, 'get', signal ? { publicKey, signal } : { publicKey });
  const r = credential.response;
  const authenticatorData = bytesOf(r.authenticatorData, 'authenticatorData');
  if (authenticatorData.length < 37) throw fail('malformed-response', 'authenticatorData is shorter than 37 bytes');
  return {
    ...(bound ?? {}),
    credentialId: toBase64Url(bytesOf(credential.rawId, 'rawId')),
    clientDataJson: toBase64Url(bytesOf(r.clientDataJSON, 'clientDataJSON')),
    authenticatorData: toBase64Url(authenticatorData),
    signature: toBase64Url(bytesOf(r.signature, 'signature')),
  };
}

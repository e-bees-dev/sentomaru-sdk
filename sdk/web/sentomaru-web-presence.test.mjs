import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  buildTransactionalPresenceChallenge, createStepUpOrchestrator, probeBrowserCapabilities, probePresenceSupport,
  createPresenceCredential, getPresenceAssertion, SentomaruPresenceError, PRESENCE_ERROR_CODES,
} from './sentomaru-web-presence.mjs';
import { createSoftAuthenticator } from './test-support/soft-authenticator.mjs';

const vectors = JSON.parse(readFileSync(new URL('../../contracts/web/web-presence-vectors-v1.json', import.meta.url), 'utf8'));

test('buildTransactionalPresenceChallenge gives the server challenge for every vector of the contract', async () => {
  assert.equal(vectors.label, 'sentomaru-web-presence-v1');
  assert.ok(vectors.challenges.length >= 8);
  for (const v of vectors.challenges) {
    const c = await buildTransactionalPresenceChallenge({
      scope: v.scope, subjectRef: v.subjectRef, operation: v.operation, operationId: v.operationId, nonce: v.nonce, payloadDigest: v.payloadDigest,
    });
    assert.equal(c.challengeBase64Url, v.challenge, v.name);
    assert.equal(c.challengeBytes.length, 32);
  }
});

test('buildTransactionalPresenceChallenge refuses every input the server refuses', async () => {
  for (const v of vectors.challengeInputsRefused) {
    await assert.rejects(buildTransactionalPresenceChallenge({
      scope: v.scope, subjectRef: v.subjectRef, operation: v.operation, operationId: v.operationId, nonce: v.nonce, payloadDigest: v.payloadDigest,
    }), TypeError, v.name);
  }
});

test('buildTransactionalPresenceChallenge digests the exact payload bytes and binds them', async () => {
  const base = { scope: { organization: 'acme', app: 'web', environment: 'prd' }, subjectRef: 'u_7f3a', operation: 'document_sign', operationId: 'op1', nonce: 'AAECAwQFBgcICQoLDA0ODw' };
  const c1 = await buildTransactionalPresenceChallenge({ ...base, payload: JSON.stringify({ docId: '42' }) });
  const c2 = await buildTransactionalPresenceChallenge({ ...base, payload: new TextEncoder().encode('{"docId":"42"}') });
  const c3 = await buildTransactionalPresenceChallenge({ ...base, payload: JSON.stringify({ docId: '99' }) });
  assert.equal(c1.challengeBase64Url, c2.challengeBase64Url);
  assert.notEqual(c1.challengeBase64Url, c3.challengeBase64Url);
  const explicit = await buildTransactionalPresenceChallenge({ ...base, payloadDigest: c1.payloadDigestBase64Url });
  assert.equal(explicit.challengeBase64Url, c1.challengeBase64Url);
});

test('createStepUpOrchestrator falls back cleanly from webauthn to turnstile to pow', async () => {
  const stepUp = createStepUpOrchestrator({
    resolveWebAuthn: async () => { throw new Error('no passkey'); },
    resolveTurnstile: async () => 'cf-turnstile-token-ok',
    resolvePow: async () => 'pow-unused',
  });
  const res = await stepUp({ operation: 'pix_transfer' });
  assert.deepEqual(res, { resolved: true, method: 'turnstile', token: 'cf-turnstile-token-ok' });

  const empty = createStepUpOrchestrator({});
  assert.deepEqual(await empty({}), { resolved: false, method: null, token: null });
});

test('probeBrowserCapabilities detects features only and never claims DBSC (#627 item 4)', () => {
  const full = probeBrowserCapabilities({
    crypto: { subtle: { generateKey: () => {} } },
    indexedDB: { open: () => {} },
    PublicKeyCredential: {},
    navigator: { credentials: { get: () => {}, create: () => {} }, userAgentData: { brands: [{ brand: 'Google Chrome', version: '146' }] } },
  });
  assert.equal(full.tier, 'full-bound');
  assert.equal(full.dbscHeaderSupported, null, 'a brand list says nothing about DBSC');
  assert.equal(probeBrowserCapabilities({ crypto: { subtle: { generateKey: () => {} } }, indexedDB: { open: () => {} } }).tier, 'signer-only');
  assert.equal(probeBrowserCapabilities({}).tier, 'fallback-only');
  assert.equal(probeBrowserCapabilities({ PublicKeyCredential: {}, navigator: { credentials: { get: () => {} } } }).webAuthn, false, 'get without create is not WebAuthn');
});

test('probePresenceSupport asks the browser and says unknown (null) when it does not answer', async () => {
  const navigator = { credentials: { get: () => {}, create: () => {} } };
  const yes = await probePresenceSupport({
    navigator,
    PublicKeyCredential: { isUserVerifyingPlatformAuthenticatorAvailable: async () => true, getClientCapabilities: async () => ({ conditionalGet: true }) },
  });
  assert.deepEqual(yes, { webAuthn: true, userVerifyingPlatformAuthenticator: true, clientCapabilities: { conditionalGet: true } });
  const throws = await probePresenceSupport({ navigator, PublicKeyCredential: { isUserVerifyingPlatformAuthenticatorAvailable: async () => { throw new Error('x'); } } });
  assert.deepEqual(throws, { webAuthn: true, userVerifyingPlatformAuthenticator: null, clientCapabilities: null });
  assert.deepEqual(await probePresenceSupport({}), { webAuthn: false, userVerifyingPlatformAuthenticator: null, clientCapabilities: null });
});

const PKC = function PublicKeyCredential() {};
const origin = 'https://shop.example.test';
const rpId = 'shop.example.test';
const b64url = bytes => Buffer.from(bytes).toString('base64url');
const regChallenge = b64url(new Uint8Array(32).fill(7));
const binding = { scope: 'org/app/prd', subjectRef: 'u_7f3a', operation: 'document_sign', operationId: 'op1', nonce: 'AAECAwQFBgcICQoLDA0ODw', payload: '{"amount":100}' };

test('createPresenceCredential calls navigator.credentials.create with the design options and returns the route members', async () => {
  const authenticator = createSoftAuthenticator({ origin });
  const out = await createPresenceCredential({ challenge: regChallenge, rpId, rpName: 'Loja', userHandle: new Uint8Array([1, 2]), userName: 'pessoa', credentials: authenticator, PublicKeyCredentialImpl: PKC });
  assert.deepEqual(Object.keys(out).sort(), ['attestationObject', 'clientDataJson', 'credentialId', 'rpId']);
  const { publicKey } = authenticator.calls[0];
  assert.equal(publicKey.attestation, 'none');
  assert.deepEqual(publicKey.authenticatorSelection, { residentKey: 'preferred', userVerification: 'required' });
  assert.deepEqual(publicKey.pubKeyCredParams.map(p => p.alg), [-7, -257]);
  assert.deepEqual([...publicKey.challenge], [...new Uint8Array(32).fill(7)]);
  const client = JSON.parse(Buffer.from(out.clientDataJson, 'base64url').toString());
  assert.equal(client.type, 'webauthn.create');
  assert.equal(client.challenge, regChallenge);
});

test('getPresenceAssertion refuses a challenge not bound to the operation on screen before any prompt', async () => {
  const authenticator = createSoftAuthenticator({ origin });
  const cred = await createPresenceCredential({ challenge: regChallenge, rpId, rpName: 'Loja', userHandle: new Uint8Array([1]), userName: 'p', credentials: authenticator, PublicKeyCredentialImpl: PKC });
  const bound = await buildTransactionalPresenceChallenge(binding);
  const other = await buildTransactionalPresenceChallenge({ ...binding, payload: '{"amount":999}' });
  await assert.rejects(
    getPresenceAssertion({ challenge: other.challengeBase64Url, rpId, allowCredentialIds: [cred.credentialId], binding, credentials: authenticator, PublicKeyCredentialImpl: PKC }),
    e => e instanceof SentomaruPresenceError && e.code === 'challenge-mismatch');
  assert.equal(authenticator.calls.filter(c => c.method === 'get').length, 0, 'no prompt for a mismatched challenge');

  const out = await getPresenceAssertion({ challenge: bound.challengeBase64Url, rpId, allowCredentialIds: [cred.credentialId], binding, credentials: authenticator, PublicKeyCredentialImpl: PKC });
  assert.deepEqual(Object.keys(out).sort(), ['authenticatorData', 'clientDataJson', 'credentialId', 'nonce', 'operationId', 'payloadDigest', 'signature', 'subjectRef']);
  assert.equal(out.payloadDigest, bound.payloadDigestBase64Url);
  assert.ok(!('userHandle' in out));
  assert.equal(JSON.parse(Buffer.from(out.clientDataJson, 'base64url').toString()).challenge, bound.challengeBase64Url);
});

test('browser refusals and a missing API are closed, recoverable errors', async () => {
  const cases = [['NotAllowedError', 'not-allowed'], ['SecurityError', 'security'], ['InvalidStateError', 'invalid-state'], ['AbortError', 'aborted'], ['UnknownError', 'failed']];
  for (const [name, code] of cases) {
    await assert.rejects(
      createPresenceCredential({ challenge: regChallenge, rpId, rpName: 'L', userHandle: new Uint8Array([1]), userName: 'p', credentials: createSoftAuthenticator({ origin, refuse: name }), PublicKeyCredentialImpl: PKC }),
      e => e instanceof SentomaruPresenceError && e.code === code && e.cause?.name === name, name);
    await assert.rejects(
      getPresenceAssertion({ challenge: regChallenge, rpId, credentials: createSoftAuthenticator({ origin, refuse: name }), PublicKeyCredentialImpl: PKC }),
      e => e instanceof SentomaruPresenceError && e.code === code, name);
  }
  await assert.rejects(getPresenceAssertion({ challenge: regChallenge, rpId, credentials: undefined, PublicKeyCredentialImpl: undefined }), e => e.code === 'unsupported');
  await assert.rejects(getPresenceAssertion({ challenge: regChallenge, rpId, credentials: { get: async () => null }, PublicKeyCredentialImpl: PKC }), e => e.code === 'malformed-response');
  await assert.rejects(createPresenceCredential({ challenge: regChallenge, rpId, rpName: 'L', userName: 'p', credentials: createSoftAuthenticator({ origin }), PublicKeyCredentialImpl: PKC }),
    e => e.code === 'invalid-input', 'no userHandle: the module never invents one');
  await assert.rejects(getPresenceAssertion({ challenge: 'short', rpId, credentials: createSoftAuthenticator({ origin }), PublicKeyCredentialImpl: PKC }), e => e.code === 'invalid-input');
  await assert.rejects(getPresenceAssertion({ challenge: regChallenge, rpId: 'Shop.Example.Test', credentials: createSoftAuthenticator({ origin }), PublicKeyCredentialImpl: PKC }), e => e.code === 'invalid-input');
  for (const e of PRESENCE_ERROR_CODES) assert.match(e, /^[a-z-]+$/);
});

test('the SDK vectors the .NET routes verify (WebPresenceSdkParityTests) have the route member sets and a bound challenge', async () => {
  const v = JSON.parse(readFileSync(new URL('../../contracts/web/web-presence-sdk-vectors-v1.json', import.meta.url), 'utf8'));
  assert.equal(v.label, 'sentomaru-web-presence-sdk-v1');
  assert.deepEqual(Object.keys(v.registration).sort(), ['attestationObject', 'clientDataJson', 'credentialId', 'origins', 'rpId', 'subjectRef']);
  // payloadDigest is left out of the stored body (32-byte values are hex there); readers put it back.
  assert.deepEqual(Object.keys(v.evaluation.presence).sort(),
    ['authenticatorData', 'clientDataJson', 'credentialId', 'nonce', 'operationId', 'origins', 'signature', 'subjectRef']);
  const c = v.presenceChallenge;
  const fromHex = h => Buffer.from(h, 'hex').toString('base64url');
  const rebuilt = await buildTransactionalPresenceChallenge({ scope: v.scope, subjectRef: v.subjectRef, operation: c.operation, operationId: c.operationId, nonce: c.nonce, payloadDigest: fromHex(c.payloadDigestHex) });
  assert.equal(rebuilt.challengeBase64Url, fromHex(c.challengeHex));
  assert.equal(JSON.parse(Buffer.from(v.evaluation.presence.clientDataJson, 'base64url').toString()).challenge, fromHex(c.challengeHex));
  assert.equal(JSON.parse(Buffer.from(v.registration.clientDataJson, 'base64url').toString()).challenge, fromHex(v.registrationChallengeHex));
});

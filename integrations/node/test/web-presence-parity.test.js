// Plano 46 / W-B02 (w191): paridade do Shield Web com o Sentomaru.AspNetCore em presença transacional, recibo de presença e DBSC.
// Vetores do contrato, os mesmos que o .NET lê: contracts/web/web-presence-receipt-vectors-v1.json (recibos assinados pelo servidor e cópias
// alteradas), contracts/web/web-presence-vectors-v1.json (challengeInputsRefused: entradas que nenhum lado aceita) e
// contracts/web/web-presence-sdk-vectors-v1.json (o membro presence que o SDK do navegador produz).
import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { createWebShieldClient } from '../src/web.js';
import {
  buildPresenceAssertion, canonicalBase64Url, dbscSignalPairs, dbscWebSignals, presencePayloadDigest, presenceReceiptMatches,
  presenceReceiptMessage, verifyPresenceReceipt,
} from '../src/web-presence.js';
import { readJson, repoRoot } from './helpers.js';

const receiptVectors = readJson(path.join(repoRoot, 'contracts/web/web-presence-receipt-vectors-v1.json'));
const presenceVectors = readJson(path.join(repoRoot, 'contracts/web/web-presence-vectors-v1.json'));
const sdkVectors = readJson(path.join(repoRoot, 'contracts/web/web-presence-sdk-vectors-v1.json'));

function recordingFetch(answer = () => ({ status: 200, body: {} })) {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url, method: init.method, headers: init.headers, body: init.body === undefined ? undefined : JSON.parse(init.body) });
    const { status, body } = answer(url, init);
    return { ok: status >= 200 && status < 300, status, text: async () => (body === undefined ? '' : JSON.stringify(body)) };
  };
  return { calls, fetchImpl };
}

const client = (fetchImpl, extra = {}) => createWebShieldClient({
  baseAddress: 'https://api.example.test', org: 'acme', app: 'web', env: 'prd', workloadToken: 'tok', fetchImpl, ...extra,
});

test('presence receipt: every shared vector gives the expected answer with the published PEM and with a keyId lookup', () => {
  assert.equal(receiptVectors.cases.length, 19);
  const { published, other } = receiptVectors.keys;
  for (const c of receiptVectors.cases) {
    const pem = receiptVectors.keys[c.key];
    assert.equal(verifyPresenceReceipt(c.receipt, pem), c.verifies, c.name);
    // Lookup by name: the published key is trusted only under its own keyId; "other" stands for a key the receipt does not name.
    const lookup = keyId => (c.key === 'published' ? (keyId === receiptVectors.keyId ? published : null) : other);
    assert.equal(verifyPresenceReceipt(c.receipt, lookup), c.verifies, `${c.name} (lookup)`);
  }
});

test('presence receipt: bad input is false, never an exception; matches compares the five members exactly', () => {
  const valid = receiptVectors.cases.find(c => c.name === 'valid').receipt;
  for (const key of [null, '', 'not a pem', '-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----', () => { throw new Error('boom'); }, () => null]) {
    assert.equal(verifyPresenceReceipt(valid, key), false);
  }
  assert.equal(presenceReceiptMessage(null), null);
  assert.equal(presenceReceiptMessage({ ...valid, verifiedAt: '4102444800' }), null);
  assert.equal(presenceReceiptMessage(valid).toString('utf8').split('\n').length, 12);
  const expected = { scope: valid.scope, subjectRef: valid.subjectRef, operation: valid.operation, operationId: valid.operationId, payloadDigest: valid.payloadDigest };
  assert.equal(presenceReceiptMatches(valid, expected), true);
  for (const member of Object.keys(expected)) assert.equal(presenceReceiptMatches(valid, { ...expected, [member]: `${expected[member]}x` }), false, member);
});

test('presence challenge: every challengeInputsRefused vector is refused before any request, and the base one goes out', async () => {
  const base = presenceVectors.challenges.find(c => c.name === 'base');
  const assertionFor = c => buildPresenceAssertion({
    subjectRef: c.subjectRef, operationId: c.operationId, payloadDigest: c.payloadDigest, nonce: c.nonce, credentialId: 'AleAf8J7vPALMjvRVszz9w',
    origins: ['https://shop.example.test'], clientDataJson: 'eyJ9', authenticatorData: 'AAAA', signature: 'AAAA',
  });
  assert.equal(presenceVectors.challengeInputsRefused.length, 15);
  let sent = 0;
  for (const c of presenceVectors.challengeInputsRefused) {
    const { calls, fetchImpl } = recordingFetch();
    const res = await client(fetchImpl).createPresenceChallenge(c);
    const refusedByChallenge = res.status === 400 && res.code === 'web-presence-format';
    assert.ok(refusedByChallenge || assertionFor(c) === null, c.name);
    // A challenge input out of format never reaches the server; a bad nonce is not a challenge input, so the assertion builder refuses it.
    if (refusedByChallenge) assert.equal(calls.length, 0, c.name);
    else sent++;
  }
  assert.equal(sent, 4, 'only the four nonce vectors are refused by the assertion builder instead of the challenge');
  const { calls, fetchImpl } = recordingFetch(() => ({ status: 200, body: { challenge: base.challenge, nonce: base.nonce, expiresInSeconds: 300 } }));
  const res = await client(fetchImpl).createPresenceChallenge(base);
  assert.equal(res.ok, true);
  assert.notEqual(assertionFor(base), null);
  assert.deepEqual(calls.map(c => [c.method, c.url, c.body]), [['POST', 'https://api.example.test/v1/acme/web/prd/web/presence-challenges',
    { subjectRef: base.subjectRef, operation: base.operation, operationId: base.operationId, payloadDigest: base.payloadDigest }]]);
});

test('presence member: the SDK vector builds unchanged and the evaluation carrying it goes as contract v2', async () => {
  const member = { ...sdkVectors.evaluation.presence, payloadDigest: Buffer.from(sdkVectors.presenceChallenge.payloadDigestHex, 'hex').toString('base64url') };
  assert.ok(canonicalBase64Url(member.payloadDigest, 32));
  const built = buildPresenceAssertion(member);
  assert.deepEqual(built, member);
  assert.equal(buildPresenceAssertion({ ...member, origins: [...member.origins, member.origins[0]] }), null, 'repeated origin');
  assert.equal(buildPresenceAssertion({ ...member, origins: ['http://shop.example.test'] }), null, 'plain http origin');
  const { calls, fetchImpl } = recordingFetch(() => ({ status: 200, body: { advisory: true, mode: 'shadow', recommendation: 'allow', presence: { state: 'verified' } } }));
  const out = await client(fetchImpl).evaluateWebPolicy(sdkVectors.evaluation.operation, [], { presence: built });
  assert.equal(out.outcome, '200');
  assert.equal(calls[0].headers['Sentomaru-Web-Contract'], '2');
  assert.deepEqual(calls[0].body, { operation: sdkVectors.evaluation.operation, signals: [], presence: member });
  const { calls: plain, fetchImpl: f2 } = recordingFetch(() => ({ status: 200, body: { advisory: true, mode: 'shadow', recommendation: 'allow' } }));
  await client(f2).evaluateWebPolicy('login', []);
  assert.equal(plain[0].headers['Sentomaru-Web-Contract'], undefined);
  // Expected value computed here (a 43-character digest literal reads as a credential to check_secrets.py): UTF-8 text, raw SHA-256, base64url.
  const text = 'pedido: 1 item, R$ 10,00';
  assert.equal(presencePayloadDigest(text), createHash('sha256').update(Buffer.from(text, 'utf8')).digest('base64url'));
  assert.equal(presencePayloadDigest(Buffer.from(text, 'utf8')), presencePayloadDigest(text));
  assert.ok(canonicalBase64Url(presencePayloadDigest(text), 32));
});

test('presence routes: paths, local format refusals, answer checks and the 422 slug', async () => {
  const reg = sdkVectors.registration;
  const challenge32 = Buffer.alloc(32, 7).toString('base64url');
  const answers = {
    'POST /web/presence-credentials/challenges': { status: 200, body: { challenge: challenge32, expiresInSeconds: 300 } },
    'POST /web/presence-credentials': { status: 201, body: { outcome: 'registered' } },
    'POST /web/presence-credentials/status': { status: 200, body: { registered: 1, lastUsedAt: null } },
    'DELETE /web/presence-credentials/u%3A7f3a': { status: 200, body: { deleted: 2 } },
  };
  const { calls, fetchImpl } = recordingFetch((url, init) => answers[`${init.method} ${url.replace('https://api.example.test/v1/acme/web/prd', '')}`]);
  const c = client(fetchImpl);
  assert.equal((await c.createPresenceRegistrationChallenge(reg.subjectRef)).ok, true);
  assert.equal((await c.registerPresenceCredential(reg)).data.outcome, 'registered');
  assert.equal((await c.getPresenceCredentialStatus(reg.subjectRef)).data.registered, 1);
  assert.equal((await c.revokePresenceCredentials('u:7f3a')).data.deleted, 2);
  assert.deepEqual(calls.map(x => `${x.method} ${x.url.replace('https://api.example.test/v1/acme/web/prd', '')}`), Object.keys(answers));
  assert.deepEqual(Object.keys(calls[1].body), ['subjectRef', 'rpId', 'origins', 'clientDataJson', 'attestationObject', 'credentialId']);
  assert.equal(calls.every(x => x.headers.Authorization === 'Bearer tok'), true);

  const { calls: none, fetchImpl: silent } = recordingFetch();
  const quiet = client(silent);
  for (const res of [await quiet.createPresenceRegistrationChallenge('u 1'), await quiet.registerPresenceCredential({ ...reg, origins: [] }),
    await quiet.getPresenceCredentialStatus(''), await quiet.revokePresenceCredentials('../x')]) {
    assert.deepEqual(res, { ok: false, status: 400, data: null, code: 'web-presence-format' });
  }
  assert.equal(none.length, 0);

  const bad = client(recordingFetch(() => ({ status: 200, body: { challenge: 'short', expiresInSeconds: 300 } })).fetchImpl);
  assert.deepEqual(await bad.createPresenceRegistrationChallenge('u_1'), { ok: false, status: 502, data: null, code: 'invalid-response' });
  const refused = client(recordingFetch(() => ({ status: 422, body: { code: 'web-presence-registration-refused', reason: 'challenge-mismatch' } })).fetchImpl);
  const r = await refused.registerPresenceCredential(reg);
  assert.equal(r.code, 'web-presence-registration-refused');
  assert.equal(r.reason, 'challenge-mismatch');
  const off = client(recordingFetch(() => ({ status: 404, body: { error: 'web-presence-off' } })).fetchImpl);
  assert.equal((await off.getPresenceCredentialStatus('u_1')).code, 'web-presence-off');
  const down = client(async () => { throw new Error('ECONNREFUSED'); });
  assert.deepEqual(await down.getPresenceCredentialStatus('u_1'), { ok: false, status: 0, data: null, outcome: 'error' });
});

test('DBSC: the four routes, networkChanged left out when unknown, answers checked, refresh signals into Fraud', async () => {
  const refresh = {
    advisory: true, state: 'verified',
    signals: [{ signalId: 'WEB_DBSC_BINDING_DOWNGRADE', state: 'NOT_DETECTED' }, { signalId: 'WEB_DBSC_SESSION_HIJACK', state: 'DETECTED' },
      { signalId: 'WEB_SESSION_KEY_MISSING', state: 'DETECTED' }],
  };
  const answers = {
    'POST /web/dbsc/challenges': { status: 200, body: { advisory: true, challenge: 'c1', expiresAt: '2100-01-01T00:05:00Z' } },
    'POST /web/dbsc/registrations': { status: 200, body: { advisory: true, state: 'registered' } },
    'POST /web/dbsc/refreshes': { status: 200, body: refresh },
    'DELETE /web/dbsc/sessions/s%2F1': { status: 204, body: undefined },
    'POST /fraud/evaluate': { status: 200, body: {} },
  };
  const { calls, fetchImpl } = recordingFetch((url, init) => answers[`${init.method} ${url.replace('https://api.example.test/v1/acme/web/prd', '')}`]);
  const c = client(fetchImpl);
  assert.equal((await c.issueDbscChallenge('s1')).ok, true);
  assert.equal((await c.registerDbscSession({ sessionRef: 's1', jwt: 'h.p.s', audience: 'https://shop.example.test/dbsc/start' })).data.state, 'registered');
  const refreshed = await c.refreshDbscSession({ sessionRef: 's1', jwt: 'h.p.s', audience: 'https://shop.example.test/dbsc/refresh', networkChanged: null });
  assert.equal(refreshed.ok, true);
  assert.equal((await c.deleteDbscSession('s/1')).status, 204);
  await c.reportWebLoginFraud({ subjectId: 'u1', operation: 'login', dbscRefresh: refreshed.data });
  assert.deepEqual(calls.map(x => `${x.method} ${x.url.replace('https://api.example.test/v1/acme/web/prd', '')}`), Object.keys(answers));
  assert.equal('networkChanged' in calls[2].body, false);
  assert.deepEqual(calls[4].body.webSignals, { dbscBindingDowngrade: false, dbscSessionHijack: true });

  await c.refreshDbscSession({ sessionRef: 's1', jwt: 'h.p.s', audience: 'a', networkChanged: true });
  assert.equal(calls.at(-1).body.networkChanged, true);
  assert.deepEqual(dbscSignalPairs(refresh), refresh.signals.slice(0, 2));
  assert.equal(dbscWebSignals({ signals: [] }), null);
  assert.equal(dbscWebSignals({ signals: [{ signalId: 'WEB_DBSC_SESSION_HIJACK', state: 'UNKNOWN' }] }), null);
  assert.equal(dbscWebSignals(null), null);
  assert.throws(() => c.issueDbscChallenge(''), TypeError);
  assert.throws(() => c.deleteDbscSession('..'), TypeError);

  const bad = client(recordingFetch(() => ({ status: 200, body: { advisory: false, state: 'verified' } })).fetchImpl);
  assert.equal((await bad.refreshDbscSession({ sessionRef: 's1', jwt: 'j', audience: 'a' })).code, 'invalid-response');
});

test('evaluation answer shape: the .NET rule (advisory shadow always, enforced step_up only to a v2 call, anything else invalid_response)', async () => {
  const advisory = { advisory: true, mode: 'shadow', recommendation: 'challenge' };
  const enforced = { advisory: false, mode: 'enforce', recommendation: 'challenge', challengeKind: 'step_up', evaluatedAction: 'challenge' };
  const run = async (body, extra = {}, options = {}) => client(recordingFetch(() => ({ status: 200, body })).fetchImpl, extra)
    .evaluateWebPolicy('pix_transfer', [], options);
  assert.equal((await run(advisory)).outcome, '200');
  const v2 = await run(enforced, { acceptEnforce: true });
  assert.deepEqual([v2.outcome, v2.requiresStepUp, v2.failClosedTriggered], ['enforced', true, false]);
  // The enforced shape to a v1 call, a non-step_up kind, the old {enforced: true} field and an empty body are not this contract.
  for (const [body, extra, options] of [[enforced, {}, {}], [{ ...enforced, challengeKind: 'presence_signature' }, { acceptEnforce: true }, {}],
    [{ enforced: true }, { acceptEnforce: true }, {}], [{}, {}, {}], [{ advisory: true, mode: 'shadow' }, {}, {}]]) {
    const out = await run(body, extra, options);
    assert.deepEqual([out.outcome, out.status, out.requiresStepUp, out.response], ['invalid_response', 502, false, null], JSON.stringify(body));
  }
  const closed = await run({ enforced: true }, { operationResilience: { pix_transfer: 'fail-closed' } });
  assert.deepEqual([closed.outcome, closed.requiresStepUp, closed.failClosedTriggered], ['invalid_response', true, true]);
});

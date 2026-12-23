// #840 (w220-3a): `txConfirmAndSign` and the offline methods of the facade (androidExtensions of hybrid-bridge-v1) against the shared
// vectors: contracts/api/operation-summary-v1-vector.json (the summaries without an amount) and
// contracts/sdk/offline-proof-chain-v1-vectors.json (the seals). The facade decides nothing: the summary and the seals reach the
// native entry exactly as given, bytes as Base64, and every refusal comes back under the code the native core gave. Host test, no device.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { createSentomaru } from '../src/bridge.ts';
import { SentomaruError, type NativeSentomaru } from '../src/types.ts';

const read = (path: string) => JSON.parse(readFileSync(new URL(`../../../${path}`, import.meta.url), 'utf8'));
const summaries = read('contracts/api/operation-summary-v1-vector.json');
const offline = read('contracts/sdk/offline-proof-chain-v1-vectors.json');

type Call = { method: string; args: Record<string, unknown> };
function fake(reply: unknown = null) {
  const calls: Call[] = [];
  const native: NativeSentomaru = { call: async (method, args) => { calls.push({ method, args }); return reply; } };
  return { calls, sdk: createSentomaru(native) };
}

test('the vectors still have the sizes this reader was written for', () => {
  assert.ok(summaries.cases.length >= 7 && summaries.refusedSummaries.length >= 20);
  assert.ok(offline.cases.length >= 5 && offline.cases[0].items.length >= 3);
});

test('every summary of the vector reaches the native entry unchanged, with the body as Base64 and no default added', async () => {
  for (const c of summaries.cases) {
    const { calls, sdk } = fake('sentomaru-tx-v3.n.t.h.s');
    const header = await sdk.txConfirmAndSign({ operationId: 'op-0123456789abcdef', body: new Uint8Array([0, 255, 16]), summary: c.summary });
    assert.equal(header, 'sentomaru-tx-v3.n.t.h.s', c.case);
    assert.deepEqual(calls, [{
      method: 'txConfirmAndSign',
      args: {
        operationId: 'op-0123456789abcdef', body: 'AP8Q', summary: c.summary, texts: undefined, reason: undefined, cancelLabel: undefined,
        biometricOnly: undefined,
      },
    }], c.case);
  }
});

test('a summary the vector refuses is still the native core\'s to refuse: the facade neither fixes nor drops it, and the refusal keeps its code', async () => {
  for (const c of summaries.refusedSummaries) {
    const calls: Call[] = [];
    const sdk = createSentomaru({
      call: async (method, args) => { calls.push({ method, args }); throw { code: 'Transaction:INVALID_SUMMARY', message: 'Transaction:INVALID_SUMMARY' }; },
    });
    await assert.rejects(sdk.txConfirmAndSign({ operationId: 'op', body: new Uint8Array(), summary: c.summary }),
      (e: unknown) => e instanceof SentomaruError && e.code === 'Transaction:INVALID_SUMMARY', c.case);
    assert.deepEqual(calls[0]!.args.summary, c.summary, c.case);
  }
});

test('the closed Transaction and Offline codes survive as the error code, and a signature is never returned with one', async () => {
  const codes = ['Transaction:NOT_ENROLLED', 'Transaction:KEY_INVALIDATED', 'Transaction:CANCELLED', 'Transaction:LOCKED_OUT',
    'Transaction:NO_USER_AUTHENTICATION', 'Transaction:UNAVAILABLE', 'Transaction:SIGNING_FAILED', 'Transaction:INVALID_SUMMARY',
    'Transaction:SCREEN_OBSCURED', 'Offline:PERMIT_INVALID', 'Offline:PERMIT_EXPIRED', 'Offline:CHAIN_FULL', 'Offline:INVALID_DIGEST'];
  for (const code of codes) {
    const sdk = createSentomaru({ call: async () => { throw { code, message: code }; } });
    const request = { operationId: 'op', body: new Uint8Array() };
    const promise = code.startsWith('Offline')
      ? sdk.offlineSeal({ permit: '{}', operationDigest: new Uint8Array(32) })
      : sdk.txConfirmAndSign({ ...request, summary: summaries.cases[0].summary });
    await assert.rejects(promise, (e: unknown) => e instanceof SentomaruError && e.code === code, code);
  }
});

test('texts, reason, cancelLabel and biometricOnly go as given', async () => {
  const { calls, sdk } = fake('h');
  const texts = { pixKeyTitle: 'Confirm the new PIX key', keyTypeLabels: { EVP: 'Random key' }, actionLabels: { demand_completion: 'Complete request' } };
  await sdk.txConfirmAndSign({ operationId: 'op', body: new Uint8Array(), summary: summaries.cases[0].summary, texts, reason: 'Pay', cancelLabel: 'Back', biometricOnly: false });
  assert.deepEqual(calls[0]!.args.texts, texts);
  assert.deepEqual([calls[0]!.args.reason, calls[0]!.args.cancelLabel, calls[0]!.args.biometricOnly], ['Pay', 'Back', false]);
});

test('txSign, txIsEnrolled and the key lifecycle pass their arguments as given; the key request body comes back as bytes', async () => {
  const { calls, sdk } = fake('AP8Q');
  const challenge = { id: '11111111-2222-4333-8444-555555555555', token: 'dG9rZW4', expiresAtEpochMs: 1_800_000_000_000, attestationChallengeB64: 'YXR0ZXN0' };
  assert.deepEqual([...(await sdk.txKeyCreate({ challenge }))], [0, 255, 16]);
  await sdk.txKeyCommit(); await sdk.txKeyAbort(); await sdk.txIsEnrolled(); await sdk.txDiscard();
  await sdk.txSign({ operationId: 'op', body: new Uint8Array([0, 255, 16]), reason: 'Pay' });
  assert.deepEqual(calls.map((c) => c.method), ['txKeyCreate', 'txKeyCommit', 'txKeyAbort', 'txIsEnrolled', 'txDiscard', 'txSign']);
  assert.deepEqual(calls[0]!.args, { challenge, biometricOnly: undefined, strongBox: undefined });
  assert.equal(calls[5]!.args.body, 'AP8Q');
});

test('every seal of the offline vector goes to offlineReconcileBody as given, in order; the digest goes as Base64 and the body comes back as bytes', async () => {
  for (const c of offline.cases) {
    const seals = c.items.map(({ recordHex: _ignored, ...seal }: Record<string, unknown>) => seal);
    const { calls, sdk } = fake('AP8Q');
    const body = await sdk.offlineReconcileBody({ permit: '{"permitId":"p"}', seals });
    assert.deepEqual([...body], [0, 255, 16], c.id);
    assert.deepEqual(calls, [{ method: 'offlineReconcileBody', args: { permit: '{"permitId":"p"}', seals } }], c.id);
  }
  const { calls, sdk } = fake({ seq: 0 });
  await sdk.offlineSeal({ permit: '{}', operationDigest: new Uint8Array([0, 255, 16]) });
  assert.deepEqual(calls[0]!.args, { permit: '{}', operationDigest: 'AP8Q' });
});

test('a reply that is not canonical Base64 is a ChannelError, never bytes', async () => {
  for (const bad of ['AP8', 'AP8Q ', 'AR==']) {
    const { sdk } = fake(bad);
    await assert.rejects(sdk.txKeyCreate({ challenge: { id: 'i', token: 't', expiresAtEpochMs: 1, attestationChallengeB64: 'AAAA' } }),
      (e: unknown) => e instanceof SentomaruError && e.code === 'ChannelError', bad);
  }
});

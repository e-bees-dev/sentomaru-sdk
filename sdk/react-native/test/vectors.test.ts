// the hybrid bridge vectors (contracts/sdk/hybrid-bridge-v1-vectors.json) read by the React Native facade: the Base64 of `bytes` in both directions, the
// refusal of every non-canonical text (`bytesRejected`, ChannelError) and the x-sentomaru-signals header built from each `reply`. Third link of the
// chain Kotlin (SnapshotVectorsTest) -> C# -> JavaScript: the header's content must be the vector's own observations. No device.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { createSentomaru } from '../src/bridge.ts';
import { buildSignalsHeader } from '../src/signalsHeader.ts';
import { SentomaruError, type NativeSentomaru } from '../src/types.ts';

const vectors = JSON.parse(readFileSync(new URL('../../../contracts/sdk/hybrid-bridge-v1-vectors.json', import.meta.url), 'utf8'));
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const fromHex = (h: string) => Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16));

function fake(reply: unknown) {
  const calls: { method: string; args: Record<string, unknown> }[] = [];
  const native: NativeSentomaru = { call: async (method, args) => { calls.push({ method, args }); return reply; } };
  return { calls, native };
}

test('the vector file still has the sizes this reader was written for', () => {
  assert.ok(vectors.bytes.length >= 5 && vectors.bytesRejected.length >= 10 && vectors.snapshots.length >= 4 && vectors.screenCapture.length >= 8);
});

test('sign.body goes out as the vector Base64 and sealedLoad comes back as the vector bytes', async () => {
  for (const v of vectors.bytes) {
    const out = fake(null);
    await createSentomaru(out.native).sign({ method: 'POST', targetUri: 'https://api.example.test/x', operation: 'op', body: fromHex(v.hex) });
    assert.equal(out.calls[0].args.body, v.base64, v.hex);
    const back = fake(v.base64);
    assert.equal(hex(await createSentomaru(back.native).sealedLoad('k')), v.hex);
  }
});

test('every non-canonical Base64 of bytesRejected is a ChannelError, never bytes', async () => {
  for (const v of vectors.bytesRejected) {
    await assert.rejects(createSentomaru(fake(v.base64).native).sealedLoad('k'),
      (e: unknown) => e instanceof SentomaruError && e.code === 'ChannelError', v.name);
  }
});

const ms = (instant: string) => new Date(Date.parse(instant)).toISOString();

test('the header built from each reply carries exactly the observations of the vector (state in capitals, detail, instants with milliseconds)', () => {
  const cases = [
    ...vectors.snapshots.map((s: any) => ({ name: s.name, observations: s.observations, reply: s.reply })),
    ...vectors.screenCapture.map((c: any) => ({ name: c.name, observations: [c.observation], reply: c.reply })),
  ];
  for (const c of cases) {
    const header = JSON.parse(buildSignalsHeader(c.reply));
    assert.equal(header.catalogVersion, vectors.catalogVersion, c.name);
    assert.equal(header.collectedAt, ms(c.reply.collectedAt), c.name);
    assert.equal(header.durationMs, c.reply.durationMs, c.name);
    assert.deepEqual(header.observations, c.observations.map((o: any) => ({ ...o, observedAt: ms(o.observedAt) })), c.name);
  }
});

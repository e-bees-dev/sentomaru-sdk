// x-sentomaru-signals built by the facade helper (src/signals.ts): same text as SignalsHeader.Build (.NET); no device.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { createSentomaru } from '../src/bridge.ts';
import {
  buildSignalsHeader, mergeSignalsOptional, SIGNALS_CATALOG_VERSION, SIGNALS_HEADER_MAX, SIGNALS_HEADER_NAME, signalsHeader, signRequestWithSignals,
} from '../src/signals.ts';
import { SentomaruError, type SignalsSnapshot } from '../src/types.ts';

const obs = (o: Partial<SignalsSnapshot['observations'][number]> = {}) => ({
  capabilityId: 'a', version: '1.0.0', state: 'not_detected', source: 's', observedAt: '2026-11-18T12:00:00Z', ...o,
});
const snap = (observations = [obs({ data: { b: 'x"y', a: 'é' } })]): SignalsSnapshot => ({ collectedAt: '2026-11-18T09:00:00-03:00', durationMs: 7, observations });

test('catalogVersion is the one of contracts/sdk/signals-catalog-v1.json', () => {
  const catalog = JSON.parse(readFileSync(new URL('../../../contracts/sdk/signals-catalog-v1.json', import.meta.url), 'utf8'));
  assert.equal(SIGNALS_CATALOG_VERSION, catalog.version);
  assert.equal(SIGNALS_HEADER_NAME, 'x-sentomaru-signals');
  assert.equal(SIGNALS_HEADER_MAX, 4096);
});

test('fixed member order, detail sorted ordinally, state in capitals, UTC instants with milliseconds, ASCII only', () => {
  const h = buildSignalsHeader(snap());
  assert.equal(h, '{"catalogVersion":"1.28.0","collectedAt":"2026-11-18T12:00:00.000Z","durationMs":7,"observations":[{"capabilityId":"a","version":"1.0.0",' +
    '"state":"NOT_DETECTED","source":"s","observedAt":"2026-11-18T12:00:00.000Z","detail":{"a":"\\u00e9","b":"x\\"y"}}]}');
  assert.doesNotThrow(() => JSON.parse(h));
  assert.match(h, /^[\x20-\x7e]*$/);
});

test('every state maps to its wire name; a missing data is an empty detail; negative duration is 0', () => {
  const states = ['detected', 'not_detected', 'unknown', 'unsupported', 'error'];
  const h = JSON.parse(buildSignalsHeader({ collectedAt: '2026-11-18T12:00:00Z', durationMs: -5, observations: states.map((state) => obs({ state })) }));
  assert.deepEqual(h.observations.map((o: { state: string }) => o.state), ['DETECTED', 'NOT_DETECTED', 'UNKNOWN', 'UNSUPPORTED', 'ERROR']);
  assert.deepEqual(h.observations[0].detail, {});
  assert.equal(h.durationMs, 0);
});

test('keys sort by code unit, not by locale', () => {
  const h = JSON.parse(buildSignalsHeader(snap([obs({ data: { b: '1', B: '2', a: '3', _: '4' } })])));
  assert.deepEqual(Object.keys(h.observations[0].detail), ['B', '_', 'a', 'b']);
});

test('over 4096 characters is an error and is never cut; exactly at the limit passes', () => {
  const big = snap(Array.from({ length: 80 }, (_, i) => obs({ capabilityId: 'cap' + i, state: 'detected', data: { k: 'v'.repeat(20) } })));
  assert.throws(() => buildSignalsHeader(big), (e: SentomaruError) => e.code === 'InvalidRequest:HEADER_VALUE');
  const base = buildSignalsHeader(snap([obs({ data: { k: '' } })]));
  const fill = SIGNALS_HEADER_MAX - base.length;
  assert.equal(buildSignalsHeader(snap([obs({ data: { k: 'x'.repeat(fill) } })])).length, SIGNALS_HEADER_MAX);
  assert.throws(() => buildSignalsHeader(snap([obs({ data: { k: 'x'.repeat(fill + 1) } })])), (e: SentomaruError) => e.code === 'InvalidRequest:HEADER_VALUE');
});

test('unknown state, bad instant, control character and non-text data are errors', () => {
  assert.throws(() => buildSignalsHeader(snap([obs({ state: 'weird' })])), (e: SentomaruError) => e.code === 'ChannelError');
  assert.throws(() => buildSignalsHeader({ ...snap(), collectedAt: 'ontem' }), (e: SentomaruError) => e.code === 'ChannelError');
  assert.throws(() => buildSignalsHeader(snap([obs({ data: { k: 'a\nb' } })])), (e: SentomaruError) => e.code === 'InvalidRequest:HEADER_VALUE');
  assert.throws(() => buildSignalsHeader(snap([obs({ data: { k: 1 as unknown as string } })])), (e: SentomaruError) => e.code === 'ChannelError');
  assert.throws(() => buildSignalsHeader({} as SignalsSnapshot), (e: SentomaruError) => e.code === 'ChannelError');
});

test('mergeSignalsOptional keeps the caller entries and refuses its own x-sentomaru-signals', () => {
  assert.deepEqual(mergeSignalsOptional({ 'x-a': '1' }, 'H'), { 'x-a': '1', 'x-sentomaru-signals': 'H' });
  assert.deepEqual(mergeSignalsOptional(undefined, 'H'), { 'x-sentomaru-signals': 'H' });
  assert.throws(() => mergeSignalsOptional({ 'X-Sentomaru-Signals': 'mine' }, 'H'), (e: SentomaruError) => e.code === 'InvalidRequest:HEADER_NAME');
});

function facade(snapshot: SignalsSnapshot = snap()) {
  const calls: { method: string; args: Record<string, unknown> }[] = [];
  const sdk = createSentomaru({
    call: async (method, args) => {
      calls.push({ method, args });
      if (method === 'collectSignalsSnapshot') return snapshot;
      if (method === 'sign') return { signature: 'sig' };
      return null;
    },
  });
  return { sdk, calls };
}

test('signalsHeader collects one snapshot with the app digests and returns the header; the facade gains no contract method', async () => {
  const { sdk, calls } = facade();
  const digests = ['a'.repeat(64)];
  assert.equal(await signalsHeader(sdk, { rasp: true, expectedSignerDigests: digests }), buildSignalsHeader(snap()));
  assert.deepEqual(calls, [{ method: 'collectSignalsSnapshot', args: { rasp: true, expectedSignerDigests: digests, session: undefined, screen: undefined, deviceThreat: undefined, nativeHook: undefined, virtualized: undefined } }]);
  assert.ok(!('signalsHeader' in sdk));
});

test('signRequestWithSignals signs with the header in optional (covered by the signature) and returns it with the signed headers', async () => {
  const { sdk, calls } = facade();
  const headers = await signRequestWithSignals(sdk, { method: 'POST', targetUri: 'https://x.test/p', operation: 'op', body: new Uint8Array([1]), optional: { 'x-a': '1' } });
  const header = buildSignalsHeader(snap());
  assert.deepEqual(calls.map((c) => c.method), ['collectSignalsSnapshot', 'sign']);
  assert.deepEqual(calls[1]!.args.optional, { 'x-a': '1', 'x-sentomaru-signals': header });
  assert.deepEqual(headers, { signature: 'sig', 'x-sentomaru-signals': header });
});

test('a header that cannot be built stops before sign', async () => {
  const { sdk, calls } = facade(snap([obs({ state: 'weird' })]));
  await assert.rejects(signRequestWithSignals(sdk, { method: 'POST', targetUri: 'https://x.test/p', operation: 'op' }), (e: SentomaruError) => e.code === 'ChannelError');
  assert.deepEqual(calls.map((c) => c.method), ['collectSignalsSnapshot']);
});

// Cross check native <-> hybrid: the fixture of every catalog capability (the shape the native SDKs send, new ids included) goes through
// the facade's header builder and comes out unchanged (id, version, state, source, detail); the header stays inside the limit.
test('every catalog fixture round-trips through buildSignalsHeader unchanged', () => {
  const catalog = JSON.parse(readFileSync(new URL('../../../contracts/sdk/signals-catalog-v1.json', import.meta.url), 'utf8'));
  assert.ok(catalog.capabilities.length >= 34);
  for (const c of catalog.capabilities) {
    const f = c.fixture;
    const header = buildSignalsHeader({ collectedAt: '2026-11-25T12:00:00Z', durationMs: 1, observations: [
      { capabilityId: f.capabilityId, version: f.version, state: f.state.toLowerCase(), source: f.source, observedAt: '2026-11-25T12:00:00Z', data: f.detail } ] });
    assert.ok(header.length <= 4096, c.capabilityId);
    const o = JSON.parse(header).observations[0];
    assert.deepEqual([o.capabilityId, o.version, o.state, o.source, o.detail], [f.capabilityId, f.version, f.state, f.source, f.detail ?? {}], c.capabilityId);
  }
});

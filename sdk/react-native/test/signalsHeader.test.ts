import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { createSentomaru } from '../src/bridge.ts';
import { buildSignalsHeader, mergeSignalsOptional, signalsHeader } from '../src/signalsHeader.ts';
import { SentomaruError } from '../src/types.ts';

const obs = (state: string) => ({ collectedAt: '2026-11-18T12:00:00Z', durationMs: 1, observations: [{ capabilityId: 'x', version: '1', state, source: 's', observedAt: '2026-11-18T12:00:00Z' }] });

test('cabeçalho de sinais: formato do SignalsHeader.cs (ordem fixa, detalhe ordenado, ASCII, UTC, estado em maiúsculas)', () => {
  const header = buildSignalsHeader({
    collectedAt: '2026-11-18T12:00:00Z', durationMs: 7,
    observations: [{ capabilityId: 'root_indicated', version: '1.0.0', state: 'not_detected', source: 'client_observed', observedAt: '2026-11-18T12:00:00+00:00', data: { b: 'ç"\\', a: 'y' } }],
  });
  assert.equal(
    header,
    '{"catalogVersion":"1.28.0","collectedAt":"2026-11-18T12:00:00.000Z","durationMs":7,"observations":[{"capabilityId":"root_indicated","version":"1.0.0","state":"NOT_DETECTED","source":"client_observed","observedAt":"2026-11-18T12:00:00.000Z","detail":{"a":"y","b":"\\u00e7\\"\\\\"}}]}',
  );
  assert.equal(buildSignalsHeader({ collectedAt: '2026-11-18T12:00:00Z', durationMs: -3, observations: [] }).includes('"durationMs":0'), true);
  for (const s of ['detected', 'notDetected', 'NOT_DETECTED', 'unknown', 'unsupported', 'error', 'stale', 'STALE']) assert.doesNotThrow(() => buildSignalsHeader(obs(s)), s);
});

test('cabeçalho de sinais: erros com código estável, nunca corte', () => {
  assert.throws(() => buildSignalsHeader(obs('talvez')), (e: unknown) => e instanceof SentomaruError && e.code === 'ChannelError');
  const big = { collectedAt: '2026-11-18T12:00:00Z', durationMs: 1, observations: [{ capabilityId: 'x', version: '1', state: 'detected', source: 's', observedAt: '2026-11-18T12:00:00Z', data: { k: 'v'.repeat(4100) } }] };
  assert.throws(() => buildSignalsHeader(big), (e: unknown) => e instanceof SentomaruError && e.code === 'InvalidRequest:HEADER_VALUE');
  assert.throws(() => buildSignalsHeader({ ...obs('detected'), collectedAt: 'ontem' }), (e: unknown) => e instanceof SentomaruError && e.code === 'ChannelError');
  const ctl = obs('detected'); ctl.observations[0].source = 'a\nb';
  assert.throws(() => buildSignalsHeader(ctl), (e: unknown) => e instanceof SentomaruError && e.code === 'InvalidRequest:HEADER_VALUE');
});

test('mergeSignalsOptional: soma ao optional do chamador e recusa cabeçalho próprio', () => {
  assert.deepEqual(mergeSignalsOptional({ a: '1' }, 'v'), { a: '1', 'x-sentomaru-signals': 'v' });
  assert.deepEqual(mergeSignalsOptional(undefined, 'v'), { 'x-sentomaru-signals': 'v' });
  assert.throws(() => mergeSignalsOptional({ 'X-Sentomaru-Signals': 'x' }, 'v'), (e: unknown) => e instanceof SentomaruError && e.code === 'InvalidRequest:HEADER_NAME');
});

test('signalsHeader(sdk): coleta o snapshot (com o digest esperado, repassado como veio) e devolve o cabeçalho', async () => {
  const calls: Array<{ method: string; args: Record<string, unknown> }> = [];
  const sdk = createSentomaru({
    call: async (method, args) => {
      calls.push({ method, args });
      return obs('detected');
    },
  });
  const digest = 'ab'.repeat(32);
  const header = await signalsHeader(sdk, { rasp: true, expectedSignerDigests: [digest] });
  assert.deepEqual(calls, [{ method: 'collectSignalsSnapshot', args: { rasp: true, expectedSignerDigests: [digest], session: undefined, screen: undefined, deviceThreat: undefined, nativeHook: undefined, virtualized: undefined } }]);
  assert.equal(header, buildSignalsHeader(obs('detected')));
  await signalsHeader(sdk);
  assert.deepEqual(calls[1].args, { rasp: undefined, expectedSignerDigests: undefined, session: undefined, screen: undefined, deviceThreat: undefined, nativeHook: undefined, virtualized: undefined });
});

test('signalsHeader(sdk): falha da ponte vira SentomaruError, sem cabeçalho', async () => {
  const sdk = createSentomaru({ call: async () => { throw { code: 'NotInitialized', message: 'x' }; } });
  await assert.rejects(signalsHeader(sdk), (e: unknown) => e instanceof SentomaruError && e.code === 'NotInitialized');
});

// Cross check native <-> hybrid: the fixture of every catalog capability (the shape the native SDKs send, new ids included) goes through
// the facade's header builder and comes out unchanged (id, version, state, source, detail); the header stays inside the limit.
test('every catalog fixture round-trips through buildSignalsHeader unchanged', () => {
  const catalog = JSON.parse(readFileSync(new URL('../../../contracts/sdk/signals-catalog-v1.json', import.meta.url), 'utf8'));
  assert.ok(catalog.capabilities.length >= 34);
  for (const c of catalog.capabilities) {
    const f = c.fixture;
    const header = buildSignalsHeader({ collectedAt: '2026-11-25T12:00:00Z', durationMs: 1, observations: [
      { capabilityId: f.capabilityId, version: f.version, state: f.state, source: f.source, observedAt: '2026-11-25T12:00:00Z', data: f.detail } ] });
    assert.ok(header.length <= 4096, c.capabilityId);
    const o = JSON.parse(header).observations[0];
    assert.deepEqual([o.capabilityId, o.version, o.state, o.source, o.detail], [f.capabilityId, f.version, f.state, f.source, f.detail ?? {}], c.capabilityId);
  }
});

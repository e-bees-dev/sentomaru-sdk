// parity of the facade with contracts/sdk/hybrid-bridge-v1.json, and the few conversions it makes.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { createSentomaru } from '../src/bridge.ts';
import { fromPlugin } from '../src/native.ts';
import { SentomaruError, type NativeSentomaru } from '../src/types.ts';

const contract = JSON.parse(readFileSync(new URL('../../../contracts/sdk/hybrid-bridge-v1.json', import.meta.url), 'utf8'));

type Call = { method: string; args: Record<string, unknown> };
function fake(reply: unknown = null) {
  const calls: Call[] = [];
  const native: NativeSentomaru = { call: async (method, args) => { calls.push({ method, args }); return reply; } };
  return { calls, sdk: createSentomaru(native) };
}

// A value for every argument name, so each facade function can be driven from the contract alone.
const sample: Record<string, unknown> = {
  organization: 'org', app: 'app', environment: 'hml', enrollmentUrl: 'https://api.example.test/enroll', allowedHosts: ['api.example.test'],
  rotationGracePeriodDays: 3, playIntegrityCloudProjectNumber: 1, renewalUrl: 'https://api.example.test/renew',
  reattestationChallengeUrl: 'https://api.example.test/c', reattestationSubmitUrl: 'https://api.example.test/s',
  reattestationMinIntervalSeconds: 60, challenge: { id: 'i', token: 't', expiresAtEpochMs: 1, attestationChallengeB64: 'AAAA' }, strongBox: true, requiresHardware: false, method: 'POST',
  targetUri: 'https://api.example.test/x', operation: 'op', body: new Uint8Array([1, 2, 3]), optional: { a: 'b' }, rasp: true,
  expectedSignerDigests: ['a'.repeat(64)], allowPlainFallback: false, plainStringsKey: 'k', key: 'asset',
  session: true, screen: true, deviceThreat: { riskyAccessibilityPackages: ['com.example.tool'], knownInputMethodPackages: ['com.example.ime'] },
  secure: false, json: '{}', publicKey: new Uint8Array([0, 255, 16]),
  // #840 androidExtensions
  biometricOnly: true, operationId: 'op-0123456789abcdef', reason: 'Pagar', cancelLabel: 'Voltar',
  summary: { amount: '12.34', currency: 'BRL', recipientName: 'Favorecido', recipientKey: 'lab@exemplo.invalid' }, texts: { confirm: 'Confirm' },
  permit: '{"permitId":"p"}', operationDigest: new Uint8Array(32), seals: [],
};

function invoke(sdk: ReturnType<typeof createSentomaru>, name: string, args: string[]) {
  const a = Object.fromEntries(args.map((n) => [n, sample[n]]));
  switch (name) {
    case 'initialize': return sdk.initialize(a as never);
    case 'enroll': return sdk.enroll(a as never);
    case 'rotate': return sdk.rotate(a as never);
    case 'sign': return sdk.sign(a as never);
    case 'collectSignalsSnapshot': return sdk.collectSignalsSnapshot(a as never);
    case 'reattestIfDue': return sdk.reattestIfDue(a.strongBox as boolean);
    case 'reattest': return sdk.reattest(a.strongBox as boolean);
    case 'sealedConfigure': return sdk.sealedConfigure(a as never);
    case 'sealedLoad': return sdk.sealedLoad(a.key as string);
    case 'sealedString': return sdk.sealedString(a.key as string);
    case 'markScreen': return sdk.markScreen('checkout', a.secure as boolean);
    case 'unmarkScreen': return sdk.unmarkScreen('checkout');
    case 'updateMalwareList': return sdk.updateMalwareList(a.json as string, a.publicKey as Uint8Array);
    case 'txKeyCreate': return sdk.txKeyCreate(a as never);
    case 'txSign': return sdk.txSign(a as never);
    case 'txConfirmAndSign': return sdk.txConfirmAndSign(a as never);
    case 'offlineSeal': return sdk.offlineSeal(a as never);
    case 'offlineReconcileBody': return sdk.offlineReconcileBody(a as never);
    default: return (sdk as unknown as Record<string, () => Promise<unknown>>)[name]!();
  }
}

// #840: `methods` plus the Android-only `androidExtensions` (transaction signature and offline chain).
const allMethods = [...contract.methods, ...contract.androidExtensions] as { name: string; args: string[]; layerArgs?: string[] }[];
const BYTES_REPLY = ['sealedLoad', 'txKeyCreate', 'offlineReconcileBody'];

test('the facade has exactly the methods of the contract and its Android extensions', () => {
  const { sdk } = fake();
  assert.deepEqual(Object.keys(sdk).sort(), allMethods.map((m) => m.name).sort());
});

test('each method calls the native entry with its own name and exactly the contract arguments', async () => {
  for (const m of allMethods) {
    const { calls, sdk } = fake(BYTES_REPLY.includes(m.name) ? 'AQID' : null);
    await invoke(sdk, m.name, m.args);
    assert.equal(calls.length, 1, m.name);
    assert.equal(calls[0]!.method, m.name);
    assert.deepEqual(Object.keys(calls[0]!.args).sort(), [...m.args, ...(m.layerArgs ?? [])].sort(), m.name);
  }
});

test('body goes as Base64 and sealedLoad comes back as bytes', async () => {
  const { calls, sdk } = fake();
  await sdk.sign({ method: 'GET', targetUri: 'https://api.example.test/x', operation: 'op', body: new Uint8Array([0, 255, 16]) });
  assert.equal(calls[0]!.args.body, 'AP8Q');
  const loaded = createSentomaru({ call: async () => 'AP8Q' });
  assert.deepEqual([...(await loaded.sealedLoad('k'))], [0, 255, 16]);
});

test('a rejection keeps the stable code; anything else is a ChannelError', async () => {
  const failing = (e: unknown) => createSentomaru({ call: async () => { throw e; } });
  await assert.rejects(failing({ code: 'NotInitialized', message: 'x' }).state(), (e: unknown) => e instanceof SentomaruError && e.code === 'NotInitialized');
  await assert.rejects(failing(new Error('boom')).state(), (e: unknown) => e instanceof SentomaruError && e.code === 'ChannelError');
});

test('the facade adds no default: an omitted option goes as undefined', async () => {
  const { calls, sdk } = fake();
  await sdk.enroll({ challenge: { id: 'i', token: 't', expiresAtEpochMs: 1, attestationChallengeB64: 'AAAA' } });
  assert.equal(calls[0]!.args.strongBox, undefined);
  assert.equal(calls[0]!.args.requiresHardware, undefined);
});

test('the Capacitor plugin entry takes {method, args} and unwraps {value}', async () => {
  const seen: unknown[] = [];
  const native = fromPlugin({ call: async (o) => { seen.push(o); return { value: 'state-x' }; } });
  assert.equal(await createSentomaru(native).state(), 'state-x');
  assert.deepEqual(seen, [{ method: 'state', args: {} }]);
  const empty = fromPlugin({ call: async () => ({}) });
  assert.equal(await createSentomaru(empty).reenrollmentReason(), null);
});

test('a Capacitor rejection keeps its code', async () => {
  const native = fromPlugin({ call: async () => { throw Object.assign(new Error('no'), { code: 'NotInitialized' }); } });
  await assert.rejects(createSentomaru(native).state(), (e: unknown) => e instanceof SentomaruError && e.code === 'NotInitialized');
});

test('the facade is the React Native one (same code after the header comment): no second logic', () => {
  const body = (url: URL) => readFileSync(url, 'utf8').split('\n').filter((l) => !l.startsWith('//')).join('\n');
  assert.equal(body(new URL('../src/bridge.ts', import.meta.url)), body(new URL('../../react-native/src/bridge.ts', import.meta.url)));
});

// LIFE-02: the session of the `session-expired` answer reaches the native side, so it can refuse a late answer.
test('renewSession passes the signed session to the native entry', async () => {
  const { calls, sdk } = fake('sess-2');
  assert.equal(await sdk.renewSession('sess-1'), 'sess-2');
  assert.deepEqual(calls.at(-1), { method: 'renewSession', args: { expectedSessionId: 'sess-1' } });
});

// Plano 43, lacuna 8: the package entry names the layer; the native core turns it into `sdkModes.sdk` = `sentomaru_<native>+capacitor`.
test('initialize carries the layer name the package entry gives, never one from the app', async () => {
  const calls: Call[] = [];
  const sdk = createSentomaru({ call: async (method, args) => { calls.push({ method, args }); return null; } }, 'capacitor');
  await sdk.initialize({ sdkWrapper: 'flutter' } as never);
  assert.equal(calls[0]!.args.sdkWrapper, 'capacitor');
  assert.match(readFileSync(new URL('../src/index.ts', import.meta.url), 'utf8'), /, 'capacitor'\);/);
});

// Plano 44: the threat detectors of the native core are reachable; the facade passes the options as given, with no default.
test('collectSignalsSnapshot forwards session, screen and deviceThreat unchanged', async () => {
  const { calls, sdk } = fake({ collectedAt: '2026-12-03T00:00:00.000Z', durationMs: 1, observations: [] });
  const deviceThreat = { riskyAccessibilityPackages: ['com.example.tool'], knownInputMethodPackages: ['com.example.ime'] };
  await sdk.collectSignalsSnapshot({ rasp: true, session: true, screen: true, deviceThreat });
  assert.deepEqual(calls[0], {
    method: 'collectSignalsSnapshot',
    args: { rasp: true, expectedSignerDigests: undefined, session: true, screen: true, deviceThreat, nativeHook: undefined, virtualized: undefined },
  });
  await sdk.collectSignalsSnapshot();
  assert.deepEqual(calls[1]!.args, { rasp: undefined, expectedSignerDigests: undefined, session: undefined, screen: undefined, deviceThreat: undefined, nativeHook: undefined, virtualized: undefined });
});

// w220-19: `nativeHook` (iOS, catalog 1.25.0) is forwarded as given; the facade adds no default.
test('collectSignalsSnapshot forwards nativeHook unchanged', async () => {
  const { calls, sdk } = fake({ collectedAt: '2026-12-21T00:00:00.000Z', durationMs: 1, observations: [] });
  await sdk.collectSignalsSnapshot({ nativeHook: true });
  assert.equal(calls[0]!.args.nativeHook, true);
});

test('collectSignalsSnapshot virtualized is forwarded as given', async () => {
  const { calls, sdk } = fake({ collectedAt: '2026-12-21T00:00:00.000Z', durationMs: 1, observations: [] });
  await sdk.collectSignalsSnapshot({ virtualized: true });
  assert.equal(calls[0]!.args.virtualized, true);
});

// Plano 44: screen marks and the signed malware list, as the native core decodes them (the key crosses as canonical Base64).
test('markScreen, unmarkScreen and updateMalwareList pass their arguments as given; the key goes as Base64', async () => {
  const { calls, sdk } = fake();
  await sdk.markScreen('checkout');
  await sdk.markScreen('cart', false);
  await sdk.unmarkScreen('checkout');
  await sdk.updateMalwareList('{"v":1}', new Uint8Array([0, 255, 16]));
  assert.deepEqual(calls, [
    { method: 'markScreen', args: { screen: 'checkout', secure: undefined } },
    { method: 'markScreen', args: { screen: 'cart', secure: false } },
    { method: 'unmarkScreen', args: { screen: 'checkout' } },
    { method: 'updateMalwareList', args: { json: '{"v":1}', publicKey: 'AP8Q' } },
  ]);
});

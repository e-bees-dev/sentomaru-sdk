// the Cordova facade against contracts/sdk/hybrid-bridge-v1.json and against the Capacitor facade (same native calls, same results).
'use strict';
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { createSentomaru, fromExec, SentomaruError } = require('../www/bridge.js');

const contract = JSON.parse(readFileSync(path.join(__dirname, '../../../contracts/sdk/hybrid-bridge-v1.json'), 'utf8'));

function fake(reply = null) {
  const calls = [];
  return { calls, sdk: createSentomaru({ call: async (method, args) => { calls.push({ method, args }); return reply; } }) };
}

const sample = {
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

function invoke(sdk, name, args) {
  const a = Object.fromEntries(args.map((n) => [n, sample[n]]));
  switch (name) {
    case 'reattestIfDue': case 'reattest': return sdk[name](a.strongBox);
    case 'sealedLoad': case 'sealedString': return sdk[name](a.key);
    case 'markScreen': return sdk.markScreen('checkout', a.secure);
    case 'unmarkScreen': return sdk.unmarkScreen('checkout');
    case 'updateMalwareList': return sdk.updateMalwareList(a.json, a.publicKey);
    default: return sdk[name](a);
  }
}

// #840: `methods` plus the Android-only `androidExtensions` (transaction signature and offline chain).
const allMethods = [...contract.methods, ...contract.androidExtensions];
const BYTES_REPLY = ['sealedLoad', 'txKeyCreate', 'offlineReconcileBody'];

test('the facade has exactly the methods of the contract and its Android extensions', () => {
  assert.deepEqual(Object.keys(fake().sdk).sort(), allMethods.map((m) => m.name).sort());
});

test('each method calls the native entry with its own name and exactly the contract arguments', async () => {
  for (const m of allMethods) {
    const { calls, sdk } = fake(BYTES_REPLY.includes(m.name) ? 'AQID' : null);
    await invoke(sdk, m.name, m.args);
    assert.equal(calls.length, 1, m.name);
    assert.equal(calls[0].method, m.name);
    assert.deepEqual(Object.keys(calls[0].args).sort(), [...m.args, ...(m.layerArgs ?? [])].sort(), m.name);
  }
});

test('same native calls and results as the Capacitor facade, for every method', async () => {
  const { createSentomaru: capacitor } = await import('../../capacitor/src/bridge.ts');
  for (const m of allMethods) {
    const record = async (make) => {
      const calls = [];
      const sdk = make({ call: async (method, args) => { calls.push({ method, args }); return BYTES_REPLY.includes(m.name) ? 'AP8Q' : 'r'; } });
      const result = await invoke(sdk, m.name, m.args);
      return { calls: JSON.parse(JSON.stringify(calls)), result: result instanceof Uint8Array ? [...result] : result };
    };
    assert.deepEqual(await record(createSentomaru), await record(capacitor), m.name);
  }
});

// Geo: Cordova has no location collection. A position the app passes in `optional` reaches the native core as given (the core
// covers it with the request signature on Android and iOS); without it, nothing is added and no earlier value is reused.
test('sign passes x-sentomaru-location through, and adds none when the app omits it', async () => {
  const { calls, sdk } = fake();
  const request = { method: 'POST', targetUri: 'https://api.example.test/x', operation: 'op' };
  const position = { 'x-sentomaru-location': '{"latitude":1,"longitude":2}' };
  await sdk.sign({ ...request, optional: position });
  await sdk.sign(request);
  assert.deepEqual(calls[0].args.optional, position);
  assert.equal(calls[1].args.optional, undefined);
});

test('body goes as Base64 and sealedLoad comes back as bytes', async () => {
  const { calls, sdk } = fake();
  await sdk.sign({ method: 'GET', targetUri: 'https://api.example.test/x', operation: 'op', body: new Uint8Array([0, 255, 16]) });
  assert.equal(calls[0].args.body, 'AP8Q');
  assert.deepEqual([...(await createSentomaru({ call: async () => 'AP8Q' }).sealedLoad('k'))], [0, 255, 16]);
});

test('a rejection keeps the stable code; anything else is a ChannelError', async () => {
  const failing = (e) => createSentomaru({ call: async () => { throw e; } });
  await assert.rejects(failing({ code: 'NotInitialized', message: 'x' }).state(), (e) => e instanceof SentomaruError && e.code === 'NotInitialized');
  await assert.rejects(failing(new Error('boom')).state(), (e) => e instanceof SentomaruError && e.code === 'ChannelError');
});

test('the facade adds no default: an omitted option goes as undefined', async () => {
  const { calls, sdk } = fake();
  await sdk.enroll({ challenge: { id: 'i', token: 't', expiresAtEpochMs: 1, attestationChallengeB64: 'AAAA' } });
  assert.equal(calls[0].args.strongBox, undefined);
  assert.equal(calls[0].args.requiresHardware, undefined);
});

test('the Cordova exec entry sends [method, args] to Sentomaru/call and unwraps {value}', async () => {
  const seen = [];
  const exec = (ok, fail, service, action, args) => { seen.push({ service, action, args }); ok({ value: 'state-x' }); };
  assert.equal(await createSentomaru(fromExec(exec)).state(), 'state-x');
  assert.deepEqual(seen, [{ service: 'Sentomaru', action: 'call', args: ['state', {}] }]);
  assert.equal(await createSentomaru(fromExec((ok) => ok({}))).reenrollmentReason(), null);
  assert.equal(await createSentomaru(fromExec((ok) => ok(undefined))).reenrollmentReason(), null);
});

test('a Cordova failure {code, message} becomes SentomaruError with that code', async () => {
  const sdk = createSentomaru(fromExec((ok, fail) => fail({ code: 'NotInitialized', message: 'no' })));
  await assert.rejects(sdk.state(), (e) => e instanceof SentomaruError && e.code === 'NotInitialized' && e.message === 'no');
  const text = createSentomaru(fromExec((ok, fail) => fail('plain text')));
  await assert.rejects(text.state(), (e) => e instanceof SentomaruError && e.code === 'ChannelError');
});

test('plugin.xml registers the Android class that exists in the source tree', () => {
  const xml = readFileSync(path.join(__dirname, '../plugin.xml'), 'utf8');
  assert.match(xml, /value="br\.com\.ebees\.sentomaru\.cordova\.SentomaruPlugin"/);
  for (const f of ['SentomaruPlugin.kt', 'BridgeValues.kt']) {
    assert.ok(xml.includes(`kotlin/br/com/ebees/sentomaru/cordova/${f}`), f);
    readFileSync(path.join(__dirname, '../android/src/main/kotlin/br/com/ebees/sentomaru/cordova', f));
  }
});

// Plano 43, lacuna 8: sentomaru.js names the layer; the native core turns it into `sdkModes.sdk` = `sentomaru_<native>+cordova`.
test('initialize carries the layer name sentomaru.js gives, never one from the app', async () => {
  const calls = [];
  const sdk = createSentomaru({ call: async (method, args) => { calls.push({ method, args }); return null; } }, 'cordova');
  await sdk.initialize({ sdkWrapper: 'flutter' });
  assert.equal(calls[0].args.sdkWrapper, 'cordova');
  assert.match(readFileSync(path.join(__dirname, '../www/sentomaru.js'), 'utf8'), /createSentomaru\(fromExec\(exec\), 'cordova'\)/);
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
  assert.deepEqual(calls[1].args, { rasp: undefined, expectedSignerDigests: undefined, session: undefined, screen: undefined, deviceThreat: undefined, nativeHook: undefined, virtualized: undefined });
});

// w220-19: `nativeHook` (iOS, catalog 1.25.0) is forwarded as given; the facade adds no default.
test('collectSignalsSnapshot forwards nativeHook unchanged', async () => {
  const { calls, sdk } = fake({ collectedAt: '2026-12-21T00:00:00.000Z', durationMs: 1, observations: [] });
  await sdk.collectSignalsSnapshot({ nativeHook: true });
  assert.equal(calls[0].args.nativeHook, true);
});

test('collectSignalsSnapshot virtualized is forwarded as given', async () => {
  const { calls, sdk } = fake({ collectedAt: '2026-12-21T00:00:00.000Z', durationMs: 1, observations: [] });
  await sdk.collectSignalsSnapshot({ virtualized: true });
  assert.equal(calls[0].args.virtualized, true);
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

import test from 'node:test';
import assert from 'node:assert/strict';
import { antiAtoWebSignals, createWebShieldClient, edgeWebSignals, leakedCredentialSignal } from '../src/index.js';

// Plano 46 / W-B11 + W-B12 + W-B14 (#608/#609): Anti-ATO web signals, observe only on the server (points zero).
const JA4 = 't13d1517h2_8daaf6152771_02713d6af862';
const SECRET = 'edge-test-only-not-a-secret';
const trusted = { trustEdgeHeaders: true, sharedSecret: SECRET, trustedProviders: ['cloudflare'], datacenterOrTorAsns: [64500] };
const edge = (over = {}) => ({ 'x-sentomaru-edge-auth': SECRET, 'x-sentomaru-edge-provider': 'cloudflare', 'x-sentomaru-edge-ja4': JA4, 'x-sentomaru-edge-asn': '64500', ...over });

test('antiAtoWebSignals keeps only declared booleans and a JA4-shaped text', () => {
  assert.equal(antiAtoWebSignals({}), null);
  assert.equal(antiAtoWebSignals({ ja4Fingerprint: 'not-a-ja4', cdpAutomation: null, other: true }), null);
  assert.deepEqual(antiAtoWebSignals({ cdpAutomation: false, ja4Fingerprint: JA4, leakedCredentialHit: 'yes' }), { ja4Fingerprint: JA4, cdpAutomation: false });
});

test('leakedCredentialSignal is fail-open and sends only the boolean', () => {
  assert.deepEqual(leakedCredentialSignal({ checked: true, compromised: true, breachCount: 12345 }), { leakedCredentialHit: true });
  assert.deepEqual(leakedCredentialSignal({ checked: true, compromised: false }), { leakedCredentialHit: false });
  assert.equal(leakedCredentialSignal({ checked: false, compromised: false, outcome: 'timeout' }), null);
  assert.equal(leakedCredentialSignal(null), null);
});

test('edgeWebSignals needs the edge proof and fails closed without a secret (.NET 4.37.0 parity)', () => {
  assert.notEqual(edgeWebSignals(edge(), trusted), null);
  assert.equal(edgeWebSignals(edge({ 'x-sentomaru-edge-auth': undefined }), trusted), null);
  assert.equal(edgeWebSignals(edge({ 'x-sentomaru-edge-auth': SECRET + 'x' }), trusted), null);
  assert.equal(edgeWebSignals(edge({ 'x-sentomaru-edge-auth': `${SECRET}, ${SECRET}` }), trusted), null);
  for (const sharedSecret of [null, '', 'short', 'has a space in it ok', 'a'.repeat(513)]) {
    assert.equal(edgeWebSignals(edge({ 'x-sentomaru-edge-auth': sharedSecret ?? undefined }), { ...trusted, sharedSecret }), null);
  }
});

test('edgeWebSignals reads the stamped provider names; the short names are aliases', () => {
  for (const [configured, stamped] of [['aws-cloudfront', 'aws-cloudfront'], ['cloudfront', 'aws-cloudfront'], ['fastly-compute', 'fastly-compute'], ['fastly', 'fastly-compute'], ['NGINX', 'nginx']]) {
    const options = { ...trusted, trustedProviders: [configured] };
    assert.notEqual(edgeWebSignals(edge({ 'x-sentomaru-edge-provider': stamped }), options), null, configured);
    assert.equal(edgeWebSignals(edge(), options), null, configured);
  }
});

test('edgeWebSignals is off by default and reads only a listed provider', () => {
  assert.equal(edgeWebSignals(edge()), null);
  assert.equal(edgeWebSignals(edge(), { trustEdgeHeaders: true, sharedSecret: SECRET }), null);   // no provider listed
  assert.equal(edgeWebSignals(edge({ 'x-sentomaru-edge-provider': 'nginx' }), trusted), null);
  assert.equal(edgeWebSignals(edge({ 'x-sentomaru-edge-provider': 'cloudflare, cloudflare' }), trusted), null);
  assert.deepEqual(edgeWebSignals(edge(), trusted), { ja4Fingerprint: JA4, asnDatacenterOrTor: true });
  assert.deepEqual(edgeWebSignals(new Headers(edge()), trusted), { ja4Fingerprint: JA4, asnDatacenterOrTor: true });
  assert.equal(edgeWebSignals(edge({ 'x-sentomaru-edge-asn': '13335', 'x-sentomaru-edge-ja4': 'bad' }), trusted), null);   // unlisted ASN never "clean"
});

test('reportWebLoginFraud sends the filtered Anti-ATO members next to the challenge result', async () => {
  let sent;
  const client = createWebShieldClient({
    baseAddress: 'https://api.example.test', org: 'ebees', app: 'portal', env: 'hml', workloadToken: 'tok-test',
    fetchImpl: async (url, init) => { sent = JSON.parse(init.body); return new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } }); },
  });
  await client.reportWebLoginFraud({ subjectId: 'u-1', operation: 'web_login', challengeResult: 'passed',
    antiAtoSignals: { ...leakedCredentialSignal({ checked: true, compromised: true }), ...edgeWebSignals(edge(), trusted), ja4Fingerprint: undefined } });
  assert.deepEqual(sent.webSignals, { challengeResult: 'passed', leakedCredentialHit: true, asnDatacenterOrTor: true });
});

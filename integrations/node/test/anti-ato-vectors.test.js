import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { antiAtoWebSignals, createWebShieldClient, edgeAsn, edgeWebSignals, leakedCredentialSignal } from '../src/index.js';

// #635: the neutral cases every server port reads (contracts/sdk/web-anti-ato-vectors-v1.json), so Python, Go, Java, PHP and this port
// declare the same members for the same input. A header given once goes as a string (Node lower-cases names); repeated, as an array.
const vectors = JSON.parse(readFileSync(new URL('../../../contracts/sdk/web-anti-ato-vectors-v1.json', import.meta.url), 'utf8'));

test('antiAtoWebSignals and leakedCredentialSignal match the shared vectors', () => {
  for (const c of vectors.antiAtoWebSignals) assert.deepEqual(antiAtoWebSignals(c.input), c.expected, c.name);
  for (const c of vectors.leakedCredentialSignal) assert.deepEqual(leakedCredentialSignal(c.input), c.expected, c.name);
});

test('edgeWebSignals matches the shared vectors, from a plain object and from Headers', () => {
  assert.ok(vectors.edgeWebSignals.length >= 25);
  for (const c of vectors.edgeWebSignals) {
    const plain = Object.fromEntries(Object.entries(c.headers).map(([k, v]) => [k, v.length === 1 ? v[0] : v]));
    assert.deepEqual(edgeWebSignals(plain, c.options), c.expected, c.name);
    if (Object.values(c.headers).every(v => v.length === 1)) {
      assert.deepEqual(edgeWebSignals(new Headers(plain), c.options), c.expected, `${c.name} (Headers)`);
    }
  }
});

test('reportWebLoginFraud merges the filtered members as the shared vectors say', async () => {
  for (const c of vectors.reportWebLoginFraud) {
    let sent;
    const fetchImpl = async (_url, init) => { sent = JSON.parse(init.body); return new Response('{"decision":"Allow","riskScore":0}', { status: 200, headers: { 'content-type': 'application/json' } }); };
    const client = createWebShieldClient({ baseAddress: 'https://api.example.test', org: 'ebees', app: 'portal', env: 'hml', workloadToken: 'tok', fetchImpl });
    await client.reportWebLoginFraud({ subjectId: 'uid-1', operation: 'web_login', challengeResult: c.input.challengeResult, antiAtoSignals: c.input.antiAtoSignals });
    assert.deepEqual(sent.webSignals ?? null, c.expectedWebSignals, c.name);
  }
});

test('edgeAsn reads the trusted edge ASN as the shared vectors say, and evaluateWebPolicy sends it only on contract v2', async () => {
  assert.ok(vectors.webEvaluationAsn.read.length >= 10);
  for (const c of vectors.webEvaluationAsn.read) {
    const plain = Object.fromEntries(Object.entries(c.headers).map(([k, v]) => [k, v.length === 1 ? v[0] : v.join(', ')]));
    assert.equal(edgeAsn(plain, c.options), c.expectedAsn, c.name);
    assert.equal(edgeAsn(new Headers(plain), c.options), c.expectedAsn, `${c.name} (Headers)`);
  }
  assert.equal(edgeAsn({ 'x-sentomaru-edge-auth': 'vector-edge-proof-0001', 'x-sentomaru-edge-provider': 'cloudflare', 'x-sentomaru-edge-asn': '16509' }), null, 'off by default');
  for (const c of vectors.webEvaluationAsn.send) {
    let sent;
    const fetchImpl = async (_url, init) => { sent = JSON.parse(init.body); return new Response('{"advisory":true,"mode":"shadow","recommendation":"defer"}', { status: 200, headers: { 'content-type': 'application/json' } }); };
    const client = createWebShieldClient({ baseAddress: 'https://api.example.test', org: 'ebees', app: 'portal', env: 'hml', workloadToken: 'tok', acceptEnforce: c.acceptEnforce, fetchImpl });
    await client.evaluateWebPolicy('login', [], { asn: c.asn });
    assert.equal(sent.asn ?? null, c.expectedBodyAsn, c.name);
  }
});

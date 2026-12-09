// Plano 46 / W-B14 (#609, #624): behaviour of the JavaScript edge connectors against contracts/web/edge-signals-vectors-v1.json
// (rule: contracts/web/edge-signals-v1.md). Each connector runs on a request that carries forged x-sentomaru-edge-* headers (an
// unknown name included) AND the SDK's own x-sentomaru-session / -tx-signature / -location / -operation. Every forged edge header must
// be gone and every SDK header must reach the origin byte for byte. The Envoy and NGINX connectors run in run_edge_proxies.py.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import { buildEdgeSignalHeaders } from '../cloudflare-worker/sentomaru-edge-signals.mjs';
import { handleSentomaruEdgeRequest, sanitizeAndAttachSentomaruHeaders } from '../fastly/sentomaru-edge-compute.js';

const root = new URL('../../../', import.meta.url);
const vectors = JSON.parse(readFileSync(new URL('contracts/web/edge-signals-vectors-v1.json', root), 'utf8'));
const cases = id => vectors.connectors.filter(c => c.connector === id);

function assertForwarded(actual, vector) {
  // #624: only the edge prefix is the connector's. The app's other x-sentomaru-* headers pass intact.
  const sdk = Object.entries(vector.input.headers).filter(([k]) => k.startsWith('x-sentomaru-') && !k.startsWith('x-sentomaru-edge-'));
  assert.ok(sdk.length >= 4, `${vector.id}: the vector carries the SDK headers`);
  for (const [name, value] of sdk) assert.equal(actual[name], value, `${vector.id}: SDK header ${name} must survive`);
  for (const name of Object.keys(vector.input.headers).filter(k => k.startsWith('x-sentomaru-edge-')))
    if (!(name in vector.expectedHeaders)) assert.equal(actual[name], undefined, `${vector.id}: forged ${name} must be removed`);
  for (const [name, value] of Object.entries(vector.expectedHeaders)) assert.equal(actual[name], value, `${vector.id}: ${name}`);
  for (const name of vector.absentHeaders) assert.equal(actual[name], undefined, `${vector.id}: ${name} must not be forwarded`);
  // Nothing x-sentomaru-* beyond what the vector expects: no forged value survives.
  const sentomaru = Object.keys(actual).filter(k => k.startsWith('x-sentomaru-')).sort();
  const expected = Object.keys(vector.expectedHeaders).filter(k => k.startsWith('x-sentomaru-')).sort();
  assert.deepEqual(sentomaru, expected, `${vector.id}: x-sentomaru-* set`);
}

const plain = headers => Object.fromEntries(Array.from(headers.entries()).map(([k, v]) => [k.toLowerCase(), v]));

test('cloudflare worker strips forged headers and stamps cf metadata and the secret from the binding', () => {
  const list = cases('cloudflare-worker');
  assert.ok(list.length >= 2);
  for (const vector of list) {
    const request = { headers: new Headers(vector.input.headers), cf: vector.input.cf };
    assertForwarded(plain(buildEdgeSignalHeaders(request, vector.input.env)), vector);
  }
});

test('fastly compute strips forged headers and stamps only the values the service passes', () => {
  for (const vector of cases('fastly-compute')) {
    const request = { headers: new Headers(vector.input.headers) };
    assertForwarded(plain(sanitizeAndAttachSentomaruHeaders(request, vector.input.options)), vector);
  }
});

test('fastly compute handler sends the sanitized request to the origin backend with the secret and the looked-up ASN', async () => {
  const vector = cases('fastly-compute')[0];
  const sent = [];
  const event = {
    request: new Request('https://shop.example.test/login', { headers: vector.input.headers }),
    client: { address: '198.51.100.7', tlsJA4: vector.input.options.ja4 },
  };
  await handleSentomaruEdgeRequest(event, {
    fetch: async (request, init) => { sent.push({ request, init }); return new Response('ok'); },
    edgeSecret: vector.input.options.edgeSecret,
    asnFor: async ip => (ip === '198.51.100.7' ? vector.input.options.asn : ''),
  });
  assert.equal(sent.length, 1);
  assert.equal(sent[0].init.backend, 'origin');
  const forwarded = plain(sent[0].request.headers);
  assert.equal(forwarded['x-sentomaru-edge-client-ip'], '198.51.100.7');
  delete forwarded['x-sentomaru-edge-client-ip'];
  // Fastly has no bot score of its own: the handler stamps none (the forged one was removed).
  const { 'x-sentomaru-edge-bot-score': _score, ...expectedHeaders } = vector.expectedHeaders;
  assertForwarded(forwarded, { ...vector, expectedHeaders, absentHeaders: [...vector.absentHeaders, 'x-sentomaru-edge-bot-score'] });
});

test('cloudfront function strips forged headers; the origin custom header carries the secret afterwards', () => {
  const source = readFileSync(fileURLToPath(new URL('../aws-cloudfront/sentomaru-edge-function.js', import.meta.url)), 'utf8');
  const context = vm.createContext({});
  vm.runInContext(source, context);
  for (const vector of cases('aws-cloudfront')) {
    const headers = Object.fromEntries(Object.entries(vector.input.headers).map(([k, v]) => [k, { value: v }]));
    const out = context.handler({ request: { headers }, viewer: { ip: vector.input.viewerIp } });
    const forwarded = Object.fromEntries(Object.entries(out.headers).map(([k, v]) => [k.toLowerCase(), v.value]));
    // The function never sets the auth header and removed the client's: CloudFront then adds the origin custom header.
    assert.equal(forwarded['x-sentomaru-edge-auth'], undefined);
    delete forwarded['x-sentomaru-edge-client-ip'];
    delete forwarded['cloudfront-viewer-asn'];
    delete forwarded['cloudfront-viewer-ja4-fingerprint'];
    assertForwarded({ ...forwarded, ...vector.input.originCustomHeaders }, vector);
  }
});

// Camada A: o envelope que o adaptador monta a partir da requisição do consumidor é o que o app assinou. Usa os vetores compartilhados do
// SDK (verification/sdk/vectors/sdk-vectors-v1.json, 81 casos) e VERIFICA a assinatura ECDSA P-256 sobre a base RFC 9421 reconstruída só
// do envelope (o que o servidor Sentomaru faz), com node:crypto. Sem a prova de corpo/URL/cabeçalho byte a byte, o servidor recusa.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, verify as cryptoVerify } from 'node:crypto';
import { buildForwardedMessage, FORWARDED_HEADERS } from '../src/extract.js';
import { SDK_VECTORS, normalizeConfig, readJson, recordingLogger } from './helpers.js';

const file = readJson(SDK_VECTORS);
const publicKey = { key: Buffer.from(file.pythonPublicKeySpki, 'base64'), format: 'der', type: 'spki', dsaEncoding: 'ieee-p1363' };

/** Base de assinatura RFC 9421 a partir do envelope (método, @target-uri, cabeçalhos) e do Signature-Input. */
function signatureBase(message) {
  const input = message.headers['signature-input'][0];
  const params = input.replace(/^sig1=/, '');
  const components = [...params.slice(1, params.indexOf(')')).matchAll(/"([^"]+)"/g)].map((m) => m[1]);
  const lines = components.map((name) => {
    if (name === '@method') return `"@method": ${message.method}`;
    if (name === '@target-uri') return `"@target-uri": ${message.uri}`;
    return `"${name}": ${message.headers[name].join(', ')}`;
  });
  lines.push(`"@signature-params": ${params}`);
  return lines.join('\n');
}

const positives = file.vectors.filter((v) => v.kind === 'positive');

test('o arquivo de vetores tem os casos que se espera', () => {
  assert.ok(positives.length >= 40, `positivos: ${positives.length}`);
  assert.ok(positives.some((v) => v.route === 'enrollment') && positives.some((v) => v.route === 'evaluation'));
});

test('A: o envelope reproduz URI, corpo e cabeçalhos assinados, e a assinatura confere', async (t) => {
  for (const v of positives) {
    await t.test(v.id, () => {
      const target = new URL(v.input.targetUri);
      const config = normalizeConfig({
        environment: 'development', baseAddress: 'http://127.0.0.1:1', publicBaseUrl: target.origin,
        org: 'org-a', app: 'app-a', env: 'hml', workloadToken: 't', logger: recordingLogger(),
      });
      const rawHeaders = [];
      for (const [name, value] of Object.entries(v.input.headers)) rawHeaders.push(name, value);
      rawHeaders.push('Content-Digest', v.expected.contentDigest, 'Signature-Input', v.python.signatureInput, 'Signature', v.python.signature, 'Authorization', 'Bearer x', 'Cookie', 'c=1');
      const body = Buffer.from(v.input.body, 'base64');
      const message = buildForwardedMessage(
        { method: v.input.method, url: target.href.slice(target.origin.length), rawHeaders, body },
        config,
      );
      assert.equal(message.uri, v.input.targetUri);
      assert.equal(message.method, v.input.method);
      assert.equal(message.body, v.input.body);
      for (const name of Object.keys(message.headers)) assert.ok(FORWARDED_HEADERS.has(name), `${name} fora da allowlist`);
      assert.ok(!('authorization' in message.headers) && !('cookie' in message.headers));
      for (const [name, value] of Object.entries(v.input.headers)) assert.deepEqual(message.headers[name.toLowerCase()], [value]);

      // O que o servidor faz com o envelope:
      const digest = `sha-256=:${createHash('sha256').update(Buffer.from(message.body, 'base64')).digest('base64')}:`;
      assert.equal(digest, v.expected.contentDigest, 'Content-Digest do corpo encaminhado');
      assert.equal(signatureBase(message), Buffer.from(v.expected.signatureBase, 'base64').toString('utf8'));
      const signature = Buffer.from(/^sig1=:(.+):$/.exec(message.headers.signature[0])[1], 'base64');
      assert.equal(cryptoVerify('sha256', Buffer.from(signatureBase(message)), publicKey, signature), true, 'assinatura ECDSA P-256 confere');
    });
  }
});

test('A: um byte trocado em URI, corpo ou cabeçalho assinado quebra a assinatura (a verificação do teste não é vazia)', () => {
  const v = positives.find((x) => x.id === 'op-signed-signals');
  const target = new URL(v.input.targetUri);
  const config = normalizeConfig({ environment: 'development', baseAddress: 'http://127.0.0.1:1', publicBaseUrl: target.origin, org: 'org-a', app: 'app-a', env: 'hml', workloadToken: 't', logger: recordingLogger() });
  const build = (mutate) => {
    const raw = [];
    for (const [n, val] of Object.entries(v.input.headers)) raw.push(n, val);
    raw.push('Content-Digest', v.expected.contentDigest, 'Signature-Input', v.python.signatureInput, 'Signature', v.python.signature);
    return buildForwardedMessage({ method: v.input.method, url: mutate.url ?? target.href.slice(target.origin.length), rawHeaders: raw, body: mutate.body ?? Buffer.from(v.input.body, 'base64') }, config);
  };
  const valid = (m) => cryptoVerify('sha256', Buffer.from(signatureBase(m)), publicKey, Buffer.from(/^sig1=:(.+):$/.exec(m.headers.signature[0])[1], 'base64'));
  assert.equal(valid(build({})), true);
  assert.equal(valid(build({ url: '/p0/org-a/app-a/hml/operations/submit?channel=fielD' })), false);
  const message = build({});
  message.headers['x-sentomaru-operation'] = ['other'];
  assert.equal(valid(message), false);
  const digestOfOther = createHash('sha256').update(Buffer.from('{"value":4}')).digest('base64');
  assert.notEqual(`sha-256=:${digestOfOther}:`, v.expected.contentDigest);
});

test('A: corpo vazio é "", corpo binário e UTF-8 saem byte a byte', () => {
  const config = normalizeConfig({ environment: 'development', baseAddress: 'http://127.0.0.1:1', publicBaseUrl: 'https://consumer.example', org: 'org-a', app: 'app-a', env: 'hml', workloadToken: 't', logger: recordingLogger() });
  const send = (body) => buildForwardedMessage({ method: 'post', url: '/x', rawHeaders: [], body }, config);
  assert.equal(send(new Uint8Array(0)).body, '');
  assert.equal(send(new Uint8Array(0)).method, 'POST');
  const binary = Uint8Array.from({ length: 256 }, (_, i) => i);
  assert.deepEqual(Buffer.from(send(binary).body, 'base64'), Buffer.from(binary));
  const utf8 = Buffer.from('{"nome":"São João 🐝"}', 'utf8');
  assert.deepEqual(Buffer.from(send(utf8).body, 'base64'), utf8);
});

test('E: corpo acima de 64 KiB, corpo não capturado e cabeçalhos duplicados', () => {
  const config = normalizeConfig({ environment: 'development', baseAddress: 'http://127.0.0.1:1', publicBaseUrl: 'https://consumer.example', org: 'org-a', app: 'app-a', env: 'hml', workloadToken: 't', logger: recordingLogger() });
  const base = { method: 'POST', url: '/x', rawHeaders: [] };
  assert.equal(buildForwardedMessage({ ...base, body: new Uint8Array(65536) }, config).body.length > 0, true);
  assert.throws(() => buildForwardedMessage({ ...base, body: new Uint8Array(65537) }, config), { name: 'BodyTooLargeError' });
  assert.throws(() => buildForwardedMessage({ ...base, body: new Uint8Array(1), bodyTooLarge: true }, config), { name: 'BodyTooLargeError' });
  assert.throws(() => buildForwardedMessage({ ...base }, config), { name: 'MissingRawBodyError' });
  assert.throws(() => buildForwardedMessage({ ...base, body: 'texto' }, config), { name: 'MissingRawBodyError' });
  const dup = buildForwardedMessage({ ...base, body: new Uint8Array(0), rawHeaders: ['X-Sentomaru-Signals', 'a', 'x-sentomaru-signals', 'b', 'X-Sentomaru-Org', 'o1', 'X-Sentomaru-Org', 'o2'] }, config);
  assert.ok(!('x-sentomaru-signals' in dup.headers));
  assert.deepEqual(dup.headers['x-sentomaru-org'], ['o1', 'o2']);
  const one = buildForwardedMessage({ ...base, body: new Uint8Array(0), rawHeaders: ['X-Sentomaru-Signals', 'a'] }, config);
  assert.deepEqual(one.headers['x-sentomaru-signals'], ['a']);
});

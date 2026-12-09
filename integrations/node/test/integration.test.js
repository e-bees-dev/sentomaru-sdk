// Ponta a ponta com HTTP real: servidor Node do "consumidor" (com o mesmo contrato req/res do Express, sem depender dele) ->
// adaptador -> Sentomaru falso. Camada D parcial: NÃO fala com a API real do Sentomaru (ver README).
import http from 'node:http';
import { Readable } from 'node:stream';
import test from 'node:test';
import assert from 'node:assert/strict';
import { createSentomaru, captureRawBody, protect, relay, protectHook } from '../src/index.js';
import { SERVER_ADAPTER_VECTORS, readJson, recordingLogger } from './helpers.js';
import { startMock } from './mock-sentomaru.js';

const vectors = readJson(SERVER_ADAPTER_VECTORS);
const UUID = (n) => `6f1c2d3e-0000-4000-8000-00000000000${n}`;
const evaluation = (extra = {}) => ({ proofStatus: 'valid', policyStatus: 'evaluated', recommendedAction: 'allow', installationId: UUID(1), ...extra });
const PROOF = { 'signature-input': 'sig1=("@method");created=1', signature: 'sig1=:AAAA:' };

/** Reproduz res.status().json() e req.originalUrl do Express sobre node:http. */
function expressLike(handler) {
  return http.createServer((req, res) => {
    req.originalUrl = req.url;
    res.status = (code) => { res.statusCode = code; return res; };
    res.json = (body) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(body)); };
    handler(req, res, (error) => { if (error) { res.statusCode = 500; res.end(String(error.message)); } else { res.statusCode = 404; res.end('no route'); } });
  });
}

async function scenario(t, { mockHandler, overrides = {}, build }) {
  const mock = await startMock(mockHandler ?? (() => ({ body: evaluation() })));
  const logger = recordingLogger();
  const sentomaru = createSentomaru({
    ...vectors.base, environment: 'development', baseAddress: mock.url, publicBaseUrl: 'https://consumer.example', logger,
    getPrincipal: (req) => (req.headers['x-test-user'] ? { sub: req.headers['x-test-user'], tenant: 'tenant-1' } : undefined),
    ...overrides,
  });
  const ran = [];
  const server = expressLike(build(sentomaru, ran));
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(async () => { server.closeAllConnections?.(); await new Promise((r) => server.close(r)); await mock.close(); });
  const call = async (path, { method = 'POST', headers = {}, body = '{"v":1}' } = {}) => {
    const response = await fetch(`http://127.0.0.1:${server.address().port}${path}`, { method, headers: { 'content-type': 'application/json', ...headers }, body: method === 'GET' ? undefined : body });
    const text = await response.text();
    return { status: response.status, headers: response.headers, json: text.startsWith('{') ? JSON.parse(text) : text };
  };
  return { sentomaru, mock, logger, ran, call, serverPort: server.address().port };
}

const router = (sentomaru, ran, route = { operation: 'submit' }) => (req, res, next) => {
  if (req.url.startsWith('/integrity')) { req.url = req.url.slice('/integrity'.length); return relay(sentomaru)(req, res, next); }
  if (req.url.startsWith('/orders')) {
    return protect(sentomaru, route)(req, res, (error) => {
      if (error) return next(error);
      ran.push(req.sentomaru);
      res.statusCode = Number(req.headers['x-force-status'] ?? 200);
      res.end('ok');
    });
  }
  return next();
};

test('rota protegida: envelope fiel, caminho cru, corpo cru e decisão aplicada', async (t) => {
  const s = await scenario(t, { build: (sentomaru, ran) => router(sentomaru, ran) });
  const withoutProof = await s.call('/orders/1', { headers: { 'x-test-user': 'user-1' } });
  assert.deepEqual([withoutProof.status, withoutProof.json.code], [401, 'proof-required']);
  assert.equal(s.mock.seen.length, 0);

  const body = '{"nome":"São João 🐝","valor":6.0}';
  const ok = await s.call('/orders/caf%C3%A9?q=a%20b+c', { headers: { ...PROOF, 'x-test-user': 'user-1', authorization: 'Bearer end-user-secret', cookie: 'sid=1' }, body });
  assert.equal(ok.status, 200);
  assert.equal(s.ran.length, 1);
  assert.equal(s.mock.seen.length, 1);
  const sent = JSON.parse(s.mock.seen[0].body);
  assert.equal(sent.operation, 'submit');
  assert.equal(sent.request.uri, 'https://consumer.example/orders/caf%C3%A9?q=a%20b+c');
  assert.equal(sent.request.body, Buffer.from(body).toString('base64'));
  assert.deepEqual(sent.context, { subject: 'user-1', tenant: 'tenant-1' });
  assert.equal(s.mock.seen[0].headers.authorization, `Bearer ${vectors.base.workloadToken}`);
  assert.ok(!JSON.stringify(sent).includes('end-user-secret') && !JSON.stringify(sent).includes('sid=1'));
  assert.ok(!s.logger.lines.join('\n').includes('end-user-secret'));
});

test('#507: x-sentomaru-location vai à avaliação byte a byte (presente, ausente, malformado) e nunca ao log', async (t) => {
  const s = await scenario(t, { build: (sentomaru, ran) => router(sentomaru, ran) });
  const h = { ...PROOF, 'x-test-user': 'user-1' };
  const declared = '{"latitude": -23.5505,"longitude":-46.6333 , "accuracy":12.0}';
  const malformed = 'nao-e-json;;  ';
  await s.call('/orders/1', { headers: { ...h, 'x-sentomaru-location': declared } });
  await s.call('/orders/1', { headers: h });
  await s.call('/orders/1', { headers: { ...h, 'x-sentomaru-location': malformed } });
  const sent = s.mock.seen.map((r) => JSON.parse(r.body).request.headers);
  assert.deepEqual(sent[0]['x-sentomaru-location'], [declared]);
  assert.ok(!('x-sentomaru-location' in sent[1]), 'ausente: o adaptador não inventa');
  // fetch tira o espaço das pontas do valor (RFC 9110); o resto segue igual, sem validar nem normalizar.
  assert.deepEqual(sent[2]['x-sentomaru-location'], [malformed.trim()]);
  const logs = s.logger.lines.join('\n');
  assert.ok(!logs.includes('-23.5505') && !logs.includes('nao-e-json'), 'a coordenada nunca vai ao log');
});

test('rota protegida: sem sessão 403, deny 403, challenge 401, replay 409, queda 503', async (t) => {
  let next = { body: evaluation() };
  const s = await scenario(t, { mockHandler: () => next, build: (sentomaru, ran) => router(sentomaru, ran) });
  const h = { ...PROOF, 'x-test-user': 'user-1' };
  assert.equal((await s.call('/orders/1', { headers: PROOF })).json.code, 'caller-context-missing');
  next = { body: evaluation({ recommendedAction: 'deny', reasonCodes: ['device-compromised'] }) };
  assert.deepEqual((await s.call('/orders/1', { headers: h })).json, { code: 'device-compromised' });
  next = { body: evaluation({ recommendedAction: 'challenge', challengeKind: 'reattest' }) };
  const challenge = await s.call('/orders/1', { headers: h });
  assert.deepEqual([challenge.status, challenge.json], [401, { code: 'challenge-required', challengeKind: 'reattest' }]);
  next = { body: evaluation({ operationId: 'op-1', firstAdmission: false }) };
  assert.equal((await s.call('/orders/1', { headers: h })).status, 409);
  next = { status: 503, body: { code: 'store-unavailable' } };
  assert.deepEqual((await s.call('/orders/1', { headers: h })).json, { code: 'store-unavailable' });
  assert.equal(s.ran.length, 0, 'a operação nunca rodou em nenhuma recusa');
});

test('corpo acima de 64 KiB é 413 e o Sentomaru nem é chamado', async (t) => {
  const s = await scenario(t, { build: (sentomaru, ran) => router(sentomaru, ran) });
  const big = await s.call('/orders/1', { headers: { ...PROOF, 'x-test-user': 'user-1' }, body: 'x'.repeat(65537) }).catch((e) => ({ status: 'reset', error: e }));
  // O servidor pode fechar a conexão antes de ler o corpo inteiro (Connection: close); os dois resultados recusam.
  assert.ok(big.status === 413 || big.status === 'reset', String(big.status));
  if (big.status === 413) assert.equal(big.json.code, 'body-limit');
  assert.equal(s.mock.seen.length, 0);
  assert.equal(s.ran.length, 0);
  const exact = await s.call('/orders/1', { headers: { ...PROOF, 'x-test-user': 'user-1' }, body: 'x'.repeat(65536) });
  assert.equal(exact.status, 200);
});

test('chunked sem Content-Length também respeita o limite', async (t) => {
  const s = await scenario(t, { build: (sentomaru, ran) => router(sentomaru, ran) });
  const port = s.serverPort;
  const send = (chunks) => new Promise((resolve) => {
    const req = http.request({ host: '127.0.0.1', port, path: '/orders/1', method: 'POST', headers: { 'transfer-encoding': 'chunked', 'content-type': 'application/json', ...PROOF, 'x-test-user': 'user-1' } }, (res) => {
      res.resume(); res.on('end', () => resolve(res.statusCode));
    });
    req.on('error', () => resolve('reset'));
    for (const c of chunks) req.write(c);
    req.end();
  });
  const before = s.mock.seen.length;
  const big = await send(Array.from({ length: 70 }, () => Buffer.alloc(1024, 0x78)));
  assert.ok(big === 413 || big === 'reset', String(big));
  assert.equal(s.mock.seen.length, before, 'o Sentomaru não foi chamado');
  assert.equal(await send(Array.from({ length: 64 }, () => Buffer.alloc(1024, 0x78))), 200);
});

test('id de operação admitido que termina em 5xx é liberado no Sentomaru', async (t) => {
  const s = await scenario(t, {
    mockHandler: (req) => (req.url.endsWith('/evaluations') ? { body: evaluation({ operationId: 'op-9', firstAdmission: true }) } : { status: 204, raw: '' }),
    build: (sentomaru, ran) => router(sentomaru, ran),
  });
  const h = { ...PROOF, 'x-test-user': 'user-1' };
  assert.equal((await s.call('/orders/1', { headers: { ...h, 'x-force-status': '200' } })).status, 200);
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(s.mock.seen.filter((r) => r.url.endsWith('/release')).length, 0, 'sucesso não libera');
  assert.equal((await s.call('/orders/1', { headers: { ...h, 'x-force-status': '500' } })).status, 500);
  await new Promise((r) => setTimeout(r, 100));
  const releases = s.mock.seen.filter((r) => r.url.endsWith('/release'));
  assert.equal(releases.length, 1);
  assert.equal(releases[0].url, `/v1/org-a/app-a/hml/installations/${UUID(1)}/operations/op-9/release`);
});

test('parser antes do middleware: sem captura é 503 integrity-unavailable; com captureRawBody funciona', async (t) => {
  const parse = (capture) => async (req, res, next) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const raw = Buffer.concat(chunks);
    if (capture) captureRawBody(req, res, raw);
    req.body = JSON.parse(raw.toString('utf8') || 'null');
    next();
  };
  for (const capture of [false, true]) {
    const s = await scenario(t, { build: (sentomaru, ran) => { const r = router(sentomaru, ran); const p = parse(capture); return (req, res, next) => p(req, res, () => r(req, res, next)); } });
    const result = await s.call('/orders/1', { headers: { ...PROOF, 'x-test-user': 'user-1' } });
    if (capture) {
      assert.equal(result.status, 200);
      assert.equal(JSON.parse(s.mock.seen[0].body).request.body, Buffer.from('{"v":1}').toString('base64'));
    } else {
      assert.deepEqual([result.status, result.json.code], [503, 'integrity-unavailable']);
      assert.equal(s.mock.seen.length, 0);
      assert.ok(s.logger.lines.some((l) => l.includes('corpo cru não foi capturado')));
    }
  }
});

test('observe: nunca bloqueia, com ou sem prova', async (t) => {
  const s = await scenario(t, {
    mockHandler: () => ({ body: evaluation({ recommendedAction: 'deny', reasonCodes: ['x'] }) }),
    build: (sentomaru, ran) => router(sentomaru, ran, { operation: 'submit', assuranceLevel: 'observe' }),
  });
  assert.equal((await s.call('/orders/1')).status, 200);
  assert.equal((await s.call('/orders/1', { headers: { ...PROOF, 'x-test-user': 'user-1' } })).status, 200);
  assert.equal(s.ran.at(-1).observation.action, 'deny');
});

// --- Repasse (S2) ---

test('repasse: inscrição e renovação encaminham o envelope assinado do app, e o app vê o que pode agir', async (t) => {
  const enrolled = { installationId: UUID(1), sessionId: UUID(2), keyId: UUID(3), hardwareStatus: 'unknown', attestationStatus: 'notEvaluated' };
  let answer = { status: 201, body: enrolled };
  const s = await scenario(t, { mockHandler: () => answer, build: (sentomaru, ran) => router(sentomaru, ran) });
  const appBody = '{"challenge":"abc","publicKey":"def"}';
  const enroll = await s.call('/integrity/v1/org-a/app-a/hml/installations', { headers: { ...PROOF, 'x-sentomaru-session': UUID(2) }, body: appBody });
  assert.deepEqual([enroll.status, enroll.json], [201, enrolled]);
  const sent = JSON.parse(s.mock.seen[0].body);
  assert.deepEqual(Object.keys(sent), ['request']);
  assert.equal(sent.request.uri, 'https://consumer.example/integrity/v1/org-a/app-a/hml/installations', 'o ponto de montagem faz parte do URI assinado');
  assert.equal(sent.request.body, Buffer.from(appBody).toString('base64'));
  assert.equal(s.mock.seen[0].url, '/v1/org-a/app-a/hml/installations');

  answer = { status: 200, body: { installationId: UUID(1), keyId: UUID(3), sessionId: UUID(2), expiresAt: 'x', ttlSeconds: 600, chainExpiresAt: 'y' } };
  const renewed = await s.call('/integrity/v1/org-a/app-a/hml/sessions', { headers: PROOF });
  assert.equal(renewed.status, 200);
  assert.equal(renewed.json.ttlSeconds, 600);

  const mapping = [
    [{ status: 422, body: { code: 'hardware-not-proven', attestationReason: 'aaguid_mismatch' } }, 422, { code: 'hardware-not-proven', attestationReason: 'aaguid_mismatch' }],
    [{ status: 401, body: { code: 'proof-invalid' } }, 401, { code: 'proof-invalid' }],
    [{ status: 401, body: { code: 'workload-required' } }, 502, { code: 'sentomaru-integration-error' }],
    [{ status: 403, body: { code: 'workload-scope' } }, 502, { code: 'sentomaru-integration-error' }],
    [{ status: 403, body: { code: 'installation-suspended' } }, 403, { code: 'installation-suspended' }],
    [{ status: 404, body: { code: 'route-format' } }, 502, { code: 'sentomaru-integration-error' }],
    [{ status: 500, body: { code: 'internal-error' } }, 503, { code: 'sentomaru-unavailable' }],
    [{ status: 503, body: { code: 'store-unavailable' } }, 503, { code: 'sentomaru-unavailable' }],
    [{ status: 409, body: { code: 'replay' } }, 409, { code: 'replay' }],
    [{ status: 400, body: { code: 'Not A Safe\ncode' } }, 400, { code: 'integrity-error' }],
  ];
  for (const [upstream, status, body] of mapping) {
    answer = upstream;
    const r = await s.call('/integrity/v1/org-a/app-a/hml/installations', { headers: PROOF });
    assert.deepEqual([r.status, r.json], [status, body], JSON.stringify(upstream));
  }
  answer = { status: 429, body: { code: 'rate-limited' }, headers: { 'retry-after': '17' } };
  const limited = await s.call('/integrity/v1/org-a/app-a/hml/installations', { headers: PROOF });
  assert.deepEqual([limited.status, limited.headers.get('retry-after')], [429, '17']);
});

test('repasse: escopo errado 404, desabilitado 503, corpo grande 413, nada chama o Sentomaru', async (t) => {
  const s = await scenario(t, { build: (sentomaru, ran) => router(sentomaru, ran) });
  assert.deepEqual((await s.call('/integrity/v1/org-a/app-a/prod/installations', { headers: PROOF })).json, { code: 'sentomaru-env-unknown' });
  const big = await s.call('/integrity/v1/org-a/app-a/hml/sessions', { headers: PROOF, body: 'x'.repeat(65537) }).catch(() => ({ status: 'reset' }));
  assert.ok(big.status === 413 || big.status === 'reset');
  assert.equal(s.mock.seen.length, 0);

  const off = await scenario(t, { overrides: { enabled: false }, build: (sentomaru, ran) => router(sentomaru, ran) });
  assert.deepEqual((await off.call('/integrity/v1/org-a/app-a/hml/installations', { headers: PROOF })).json, { code: 'sentomaru-disabled' });
  assert.equal(off.mock.seen.length, 0);
});

test('repasse: desafio exige sessão, chamador usável e authorizeCaller', async (t) => {
  const challenge = { challengeId: UUID(1), challenge: 'c', attestationChallenge: 'a', expiresAt: '2100-01-01T00:00:00Z' };
  const s = await scenario(t, {
    mockHandler: () => ({ status: 201, body: challenge }),
    overrides: { authorizeCaller: (caller) => (caller.tenant === 'tenant-1' ? null : { status: 403, body: { code: 'tenant-forbidden' } }) },
    build: (sentomaru, ran) => router(sentomaru, ran),
  });
  assert.deepEqual((await s.call('/integrity/challenges')).json, { code: 'authentication-required' });
  const ok = await s.call('/integrity/challenges', { headers: { 'x-test-user': 'user-1' }, body: '{"publicKeyPem":"-----BEGIN PUBLIC KEY-----"}' });
  assert.deepEqual([ok.status, ok.json], [201, challenge]);
  assert.deepEqual(JSON.parse(s.mock.seen[0].body), { subject: 'user-1', tenant: 'tenant-1', publicKeyPem: '-----BEGIN PUBLIC KEY-----' });
  assert.deepEqual((await s.call('/integrity/challenges', { headers: { 'x-test-user': 'anonymous' } })).json, { code: 'caller-context-missing' });

  const noAuthorize = await scenario(t, { build: (sentomaru, ran) => router(sentomaru, ran) });
  assert.deepEqual((await noAuthorize.call('/integrity/challenges', { headers: { 'x-test-user': 'user-1' } })).json, { code: 'integrity-unavailable' });
  assert.equal(noAuthorize.mock.seen.length, 0, 'sem authorizeCaller nenhum desafio sai');

  const denied = await scenario(t, {
    overrides: { authorizeCaller: () => ({ status: 403, body: { code: 'tenant-forbidden' } }) },
    build: (sentomaru, ran) => router(sentomaru, ran),
  });
  assert.deepEqual((await denied.call('/integrity/challenges', { headers: { 'x-test-user': 'user-1' } })).json, { code: 'tenant-forbidden' });
  assert.equal(denied.mock.seen.length, 0);
});

// --- Fastify (objetos fakes: o pacote não depende do Fastify) ---

function fastifyCall(sentomaru, route, { rawHeaders, body, url = '/orders/1', user = { sub: 'user-1', tenant: 'tenant-1' } }) {
  const sent = {};
  const request = { user, raw: { method: 'POST', url, rawHeaders, headers: {}, socket: {} } };
  const reply = {
    raw: { statusCode: 200, once() {} },
    header(name, value) { sent.header = [name, value]; return this; },
    code(status) { sent.status = status; return this; },
    send(payload) { sent.payload = payload; return this; },
  };
  const payload = Readable.from([Buffer.from(body)]);
  payload.headers = {};
  return protectHook(sentomaru, route)(request, reply, payload).then((result) => ({ result, sent, request, reply }));
}

test('Fastify preParsing: recusa responde e encerra; aceitação devolve os mesmos bytes ao parser', async (t) => {
  let answer = { body: evaluation({ recommendedAction: 'deny', reasonCodes: ['nope'] }) };
  const mock = await startMock(() => answer);
  t.after(() => mock.close());
  const sentomaru = createSentomaru({ ...vectors.base, environment: 'development', baseAddress: mock.url, logger: recordingLogger() });
  const headers = ['Signature-Input', PROOF['signature-input'], 'Signature', PROOF.signature, 'Host', 'consumer.example'];

  const refused = await fastifyCall(sentomaru, { operation: 'submit' }, { rawHeaders: headers, body: '{"v":1}' });
  assert.equal(refused.sent.status, 403);
  assert.deepEqual(refused.sent.payload, { code: 'nope' });
  assert.equal(refused.result, refused.reply, 'devolve o reply (Fastify encerra a requisição)');

  answer = { body: evaluation() };
  const accepted = await fastifyCall(sentomaru, { operation: 'submit' }, { rawHeaders: headers, body: '{"v":1}' });
  assert.equal(accepted.request.sentomaru.decision.reason, 'verified');
  const replay = [];
  for await (const chunk of accepted.result) replay.push(chunk);
  assert.equal(Buffer.concat(replay).toString(), '{"v":1}');
  assert.equal(accepted.result.receivedEncodedLength, 7);
  const sent = JSON.parse(mock.seen.at(-1).body);
  assert.equal(sent.request.uri, 'https://consumer.example/orders/1');
  assert.equal(sent.request.body, Buffer.from('{"v":1}').toString('base64'));
});

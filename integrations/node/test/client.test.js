import test from 'node:test';
import assert from 'node:assert/strict';
import { createClient, parseRetryAfter } from '../src/client.js';
import { SERVER_ADAPTER_VECTORS, normalizeConfig, readJson, recordingLogger } from './helpers.js';
import { startMock } from './mock-sentomaru.js';

const vectors = readJson(SERVER_ADAPTER_VECTORS);
const UUID = (n) => `6f1c2d3e-0000-4000-8000-00000000000${n}`;

async function withMock(handler, overrides, run) {
  const mock = await startMock(handler);
  const logger = recordingLogger();
  const config = normalizeConfig({ ...vectors.base, environment: 'development', baseAddress: mock.url, publicBaseUrl: undefined, logger, ...overrides });
  try {
    await run({ client: createClient(config), mock, logger, config });
  } finally {
    await mock.close();
  }
}

const evaluation = { proofStatus: 'valid', policyStatus: 'evaluated', recommendedAction: 'allow', completionReceipt: { opaque: true } };

test('evaluate: Bearer do workload, caminho com escopo, JSON, e o recibo passa como veio', async () => {
  await withMock(() => ({ body: evaluation }), {}, async ({ client, mock }) => {
    const request = { operation: 'submit', request: { method: 'POST', uri: 'https://c.example/x', headers: {}, body: '' }, context: { subject: 's', tenant: 't' } };
    const result = await client.evaluate(request);
    assert.equal(result.ok, true);
    assert.deepEqual(result.value.completionReceipt, { opaque: true });
    const [seen] = mock.seen;
    assert.equal(seen.method, 'POST');
    assert.equal(seen.url, '/v1/org-a/app-a/hml/evaluations');
    assert.equal(seen.headers.authorization, `Bearer ${vectors.base.workloadToken}`);
    assert.equal(seen.headers['content-type'], 'application/json');
    assert.deepEqual(JSON.parse(seen.body), request);
  });
});

test('evaluate: erro do servidor mantém status e código; corpo sem JSON usa o código do status', async () => {
  const cases = [
    [{ status: 403, body: { code: 'installation-suspended', attestationReason: 'x_y' } }, 403, 'installation-suspended', 'x_y'],
    [{ status: 401, raw: 'not json' }, 401, 'workload-required', undefined],
    [{ status: 403, raw: '' }, 403, 'workload-scope', undefined],
    [{ status: 503, raw: '<html>' }, 503, 'store-unavailable', undefined],
    [{ status: 500, body: {} }, 500, 'internal-error', undefined],
    [{ status: 429, body: { code: 'rate-limited' }, headers: { 'retry-after': '7' } }, 429, 'rate-limited', undefined],
  ];
  for (const [answer, status, code, reason] of cases) {
    await withMock(() => answer, {}, async ({ client }) => {
      const result = await client.evaluate({ operation: 'submit' });
      assert.equal(result.ok, false);
      assert.equal(result.status, status);
      assert.equal(result.code, code);
      assert.equal(result.attestationReason, reason);
    });
  }
});

test('evaluate: 2xx sem os campos do contrato nunca vira allow', async () => {
  for (const raw of ['', 'null', '[]', '{}', '{"recommendedAction":"allow"}', 'not json']) {
    await withMock(() => ({ raw }), {}, async ({ client }) => {
      const result = await client.evaluate({ operation: 'submit' });
      assert.equal(result.ok, false, raw);
      assert.equal(result.status, 500);
      assert.equal(result.code, 'internal-error');
    });
  }
});

test('timeout e queda de rede são 503 store-unavailable, sem texto livre do erro', async () => {
  await withMock(() => ({ hang: true }), { timeoutMs: 50, enrollmentTimeoutMs: 50 }, async ({ client, logger }) => {
    const started = Date.now();
    const result = await client.evaluate({ operation: 'submit' });
    assert.ok(Date.now() - started < 2000);
    assert.deepEqual([result.ok, result.status, result.code], [false, 503, 'store-unavailable']);
    assert.ok(!logger.lines.join('\n').includes(vectors.base.workloadToken));
  });
  const config = normalizeConfig({ ...vectors.base, environment: 'development', baseAddress: 'http://127.0.0.1:1', publicBaseUrl: undefined, logger: recordingLogger() });
  const result = await createClient(config).evaluate({ operation: 'submit' });
  assert.deepEqual([result.ok, result.status, result.code], [false, 503, 'store-unavailable']);
});

test('o cancelamento do chamador propaga (não vira 503)', async () => {
  await withMock(() => ({ hang: true }), {}, async ({ client }) => {
    const controller = new AbortController();
    const pending = client.evaluate({ operation: 'submit' }, controller.signal);
    setTimeout(() => controller.abort(), 20);
    await assert.rejects(pending);
  });
});

test('redirecionamento é recusado e o token de workload nunca segue o Location', async () => {
  const other = await startMock(() => ({ body: evaluation }));
  try {
    await withMock(() => ({ status: 307, headers: { location: `${other.url}/steal` }, body: {} }), {}, async ({ client }) => {
      const result = await client.evaluate({ operation: 'submit' });
      assert.equal(result.ok, false);
      assert.equal(result.status, 503);
    });
    assert.equal(other.seen.length, 0, 'nada chegou ao destino do redirecionamento');
  } finally {
    await other.close();
  }
});

test('inscrição espera o timeout longo; avaliação o curto', async () => {
  const slow = () => new Promise((resolve) => setTimeout(() => resolve({ status: 201, body: { installationId: UUID(1), sessionId: UUID(2), keyId: UUID(3), hardwareStatus: 'unknown', attestationStatus: 'notEvaluated' } }), 150));
  await withMock(slow, { timeoutMs: 50, enrollmentTimeoutMs: 2000 }, async ({ client }) => {
    assert.equal((await client.evaluate({})).status, 503);
    assert.equal((await client.completeEnrollment({ request: {} })).ok, true);
  });
});

test('inscrição e renovação: campos fora do contrato são descartados, respostas incompletas são 502', async () => {
  const enrolled = { installationId: UUID(1), sessionId: UUID(2), keyId: UUID(3), subject: 's', tenant: 't', hardwareStatus: 'unknown', attestationStatus: 'notEvaluated', surprise: 'x' };
  await withMock(() => ({ status: 201, body: enrolled }), {}, async ({ client, mock }) => {
    const r = await client.completeEnrollment({ request: { method: 'POST' } });
    assert.equal(r.ok, true);
    assert.equal(r.status, 201);
    assert.ok(!('surprise' in r.value));
    assert.equal(mock.seen[0].url, '/v1/org-a/app-a/hml/installations');
  });
  const bad = [
    { ...enrolled, installationId: '00000000-0000-0000-0000-000000000000' },
    { ...enrolled, keyId: undefined },
    { ...enrolled, attestationStatus: 'trusted' },
    { ...enrolled, hardwareStatus: ' ' },
  ];
  for (const body of bad) {
    await withMock(() => ({ status: 201, body }), {}, async ({ client }) => {
      const r = await client.completeEnrollment({ request: {} });
      assert.deepEqual([r.ok, r.status, r.code], [false, 502, 'invalid-response']);
    });
  }
  const renewal = { installationId: UUID(1), keyId: UUID(3), sessionId: UUID(2), expiresAt: '2100-01-01T00:00:00Z', ttlSeconds: 600, chainExpiresAt: '2100-01-02T00:00:00Z' };
  await withMock(() => ({ body: renewal }), {}, async ({ client, mock }) => {
    assert.deepEqual((await client.renewSession({ request: {} })).value, renewal);
    assert.equal(mock.seen[0].url, '/v1/org-a/app-a/hml/sessions');
  });
  for (const ttlSeconds of [0, 86401, 1.5, '600']) {
    await withMock(() => ({ body: { ...renewal, ttlSeconds } }), {}, async ({ client }) => {
      assert.equal((await client.renewSession({ request: {} })).status, 502);
    });
  }
});

test('desafio e liberação de id de operação usam os caminhos do contrato', async () => {
  await withMock(() => ({ status: 201, body: { challengeId: UUID(1), challenge: 'c', attestationChallenge: 'a', expiresAt: '2100-01-01T00:00:00Z' } }), {}, async ({ client, mock }) => {
    assert.equal((await client.issueChallenge({ subject: 's', tenant: 't' })).ok, true);
    assert.equal(mock.seen[0].url, '/v1/org-a/app-a/hml/challenges');
  });
  await withMock(() => ({ status: 204, raw: '' }), {}, async ({ client, mock }) => {
    assert.equal((await client.releaseOperation(UUID(1), 'op/1 ?x')).ok, true);
    assert.equal(mock.seen[0].url, `/v1/org-a/app-a/hml/installations/${UUID(1)}/operations/op%2F1%20%3Fx/release`);
  });
});

test('Retry-After: delta, data HTTP, limites e lixo', () => {
  const now = Date.parse('2026-11-18T12:00:00Z');
  assert.equal(parseRetryAfter('7', now), 7);
  assert.equal(parseRetryAfter('0', now), 1);
  assert.equal(parseRetryAfter('999999', now), 86400);
  assert.equal(parseRetryAfter('Wed, 18 Nov 2026 12:00:30 GMT', now), 30);
  assert.equal(parseRetryAfter('Wed, 18 Nov 2026 11:00:00 GMT', now), undefined);
  assert.equal(parseRetryAfter('soon', now), undefined);
  assert.equal(parseRetryAfter(null, now), undefined);
});

import test from 'node:test';
import assert from 'node:assert/strict';
import { createContextRateLimiter, createWebShieldClient, pseudonymizeRef, webDeviceId } from '../src/index.js';

test('webDeviceId and pseudonymizeRef are deterministic and never expose raw input', () => {
  const id1 = webDeviceId('tenant-a', 'user-123', 'chrome');
  const id2 = webDeviceId('tenant-a', 'user-123', 'chrome');
  assert.equal(id1, id2);
  assert.match(id1, /^web-[0-9a-f]{32}$/);
  assert.ok(!id1.includes('user-123'));

  const ref = pseudonymizeRef('secret-key', 'session', 'raw-session-token');
  assert.match(ref, /^[A-Za-z0-9_-]{43}$/);
  assert.ok(!ref.includes('raw-session-token'));
});

test('createWebShieldClient supports fail-open and per-operation fail-closed on upstream failure', async () => {
  const calls = [];
  const failingFetch = async (url, init) => {
    calls.push({ url, headers: init.headers });
    return new Response('upstream error', { status: 503 });
  };

  const client = createWebShieldClient({
    baseAddress: 'https://api.example.test',
    org: 'ebees',
    app: 'portal',
    env: 'hml',
    workloadToken: 'tok-test',
    acceptEnforce: true,
    operationResilience: { pix_transfer: 'fail-closed' },
    fetchImpl: failingFetch,
  });

  const openRes = await client.evaluateWebPolicy('web_session', []);
  assert.equal(openRes.outcome, 'http_error');
  assert.equal(openRes.requiresStepUp, false);
  assert.equal(openRes.failClosedTriggered, false);
  assert.equal(calls[0].headers['Sentomaru-Web-Contract'], '2');

  const closedRes = await client.evaluateWebPolicy('pix_transfer', []);
  assert.equal(closedRes.outcome, 'http_error');
  assert.equal(closedRes.requiresStepUp, true);
  assert.equal(closedRes.failClosedTriggered, true);
});

test('createWebShieldClient.reportWebLoginFraud sends subjectLabel when provided', async () => {
  let sentBody = null;
  const client = createWebShieldClient({
    baseAddress: 'https://api.example.test',
    org: 'ebees',
    app: 'portal',
    env: 'hml',
    workloadToken: 'tok-test',
    fetchImpl: async (_url, init) => {
      sentBody = JSON.parse(init.body);
      return new Response(JSON.stringify({ decision: 'Allow', riskScore: 0 }), { status: 200 });
    },
  });

  const res = await client.reportWebLoginFraud({
    subjectId: 'uid-42',
    subjectLabel: 'alice@example.com',
    operation: 'web_login',
  });
  assert.equal(res.ok, true);
  assert.equal(sentBody.subjectId, 'uid-42');
  assert.equal(sentBody.subjectLabel, 'alice@example.com');
  assert.equal(sentBody.context.operation, 'web_login');
});

test('createContextRateLimiter enforces per (tenant, subject, session, operation) sliding window and observe mode', () => {
  let clock = 1_000_000;
  let violations = 0;
  const observeLimiter = createContextRateLimiter({
    limit: 2,
    windowMs: 10_000,
    mode: 'observe',
    now: () => clock,
    onViolation: () => { violations++; },
  });

  const ctx = { tenant: 't1', subject: 'u1', session: 's1', operation: 'pix_transfer' };
  assert.equal(observeLimiter.check(ctx).allowed, true);
  assert.equal(observeLimiter.check(ctx).allowed, true);
  const third = observeLimiter.check(ctx);
  assert.equal(third.allowed, true);
  assert.equal(third.wouldBlock, true);
  assert.equal(violations, 1);

  const enforceLimiter = createContextRateLimiter({ limit: 1, windowMs: 10_000, mode: 'enforce', now: () => clock });
  assert.equal(enforceLimiter.check(ctx).allowed, true);
  const blocked = enforceLimiter.check(ctx);
  assert.equal(blocked.allowed, false);
  assert.equal(blocked.wouldBlock, true);
  assert.ok(blocked.retryAfterSeconds >= 1);

  // Different subject is unaffected
  assert.equal(enforceLimiter.check({ ...ctx, subject: 'u2' }).allowed, true);

  // Window slides forward
  clock += 10_001;
  assert.equal(enforceLimiter.check(ctx).allowed, true);
});

test('context rate limiter is bounded, hashes keys and prunes expired buckets automatically', () => {
  let t = 1_000_000;
  const limiter = createContextRateLimiter({ limit: 5, windowMs: 10_000, mode: 'enforce', now: () => t, maxKeys: 50 });
  for (let i = 0; i < 50; i++) assert.equal(limiter.check({ tenant: 't', subject: `u${i}`, operation: 'op' }).allowed, true);
  assert.equal(limiter.size, 50);
  assert.equal(limiter.holdsRawKey('u1'), false);
  const over = limiter.check({ tenant: 't', subject: 'new', operation: 'op' });
  assert.equal(over.wouldBlock, true);
  assert.equal(over.allowed, false);
  assert.equal(limiter.size, 50);
  assert.equal(limiter.check({ tenant: 't', subject: 'u0', operation: 'op' }).allowed, true);
  t += 11_000;
  assert.equal(limiter.check({ tenant: 't', subject: 'new', operation: 'op' }).allowed, true);
  assert.equal(limiter.size, 1);
});

test('webDeviceId and pseudonymizeRef match the vectors shared by the six server SDKs', async () => {
  const { readFile } = await import('node:fs/promises');
  const file = new URL('../../../contracts/sdk/server-adapter-vectors-v1.json', import.meta.url);
  const vectors = JSON.parse(await readFile(file, 'utf8'));
  const refs = JSON.parse(await readFile(new URL('../../../contracts/sdk/pseudonym-ref-vectors-v1.json', import.meta.url), 'utf8')).pseudonymizeRef;
  assert.ok(vectors.webDeviceId.length >= 7 && refs.length >= 5);
  for (const c of vectors.webDeviceId) assert.equal(webDeviceId(...c.input), c.expected, c.name);
  for (const c of refs) assert.equal(pseudonymizeRef(c.key, c.domain, ...c.parts), c.expected, c.name);
});

test('deleteWebSessionKey gives up at the timeout instead of hanging', async () => {
  const hangingFetch = (url, init) => new Promise((resolve, reject) =>
    init.signal.addEventListener('abort', () => reject(Object.assign(new Error('aborted'), { name: 'AbortError' }))));
  const client = createWebShieldClient({
    baseAddress: 'https://api.example.test', org: 'o', app: 'a', env: 'hml', workloadToken: 't', timeoutMs: 100, fetchImpl: hangingFetch,
  });
  assert.deepEqual(await client.deleteWebSessionKey('ref'), { ok: false, status: 0, outcome: 'timeout' });
});

test('the four Shield Web flows against a local HTTP server', async () => {
  const { createServer } = await import('node:http');
  const seen = [];
  const server = createServer((req, res) => {
    seen.push(`${req.method} ${req.url} ${req.headers.authorization}`);
    req.resume();
    req.on('end', () => { res.setHeader('Content-Type', 'application/json'); res.end('{"advisory":true,"mode":"shadow","recommendation":"allow"}'); });
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const client = createWebShieldClient({
      baseAddress: `http://127.0.0.1:${server.address().port}`, org: 'o', app: 'a', env: 'hml', workloadToken: 'tok',
    });
    assert.equal((await client.relayCspReport('{}')).ok, true);
    assert.equal((await client.evaluateWebPolicy('pix', [])).outcome, '200');
    assert.equal((await client.registerWebSessionKey({ sessionRef: 'r' })).status, 200);
    assert.equal((await client.issueWebSessionNonce('r')).status, 200);
    assert.equal((await client.checkWebSessionProof({ sessionRef: 'r' })).status, 200);
    assert.equal((await client.deleteWebSessionKey('a/b')).status, 200);
    assert.equal((await client.reportWebLoginFraud({ subjectId: 'u1', operation: 'login' })).status, 200);
  } finally {
    server.close();
  }
  assert.deepEqual(seen, ['POST web/csp-reports', 'POST web/evaluations', 'POST web/session-keys', 'POST web/session-nonces',
    'POST web/session-proofs', 'DELETE web/session-keys/a%2Fb', 'POST fraud/evaluate']
    .map(line => line.replace(' ', ' /v1/o/a/hml/') + ' Bearer tok'));
});

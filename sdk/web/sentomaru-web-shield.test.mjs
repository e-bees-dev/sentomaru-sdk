import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { setFlagsFromString } from 'node:v8';
import { runInNewContext } from 'node:vm';
import { createWorkSearch, createWorkSolver } from './sentomaru-web-work.mjs';
import * as messages from './sentomaru-web-shield-messages.mjs';
import { createSentomaruShield, signing, loginChallenge, stepUp, automationHint, domGuard, SentomaruSigningError } from './sentomaru-web-shield.mjs';
import { buildTransactionalPresenceChallenge } from './sentomaru-web-presence.mjs';
import { createSoftAuthenticator } from './test-support/soft-authenticator.mjs';
import { Observable } from './test-support/mini-rx.mjs';

// w241. Node's fetch classes are the WHATWG ones. The server here is a function: `routes['POST /path']` answers a Request.
const API = 'https://shop.example.test';
// The file takes about 4 s. One that never ends (seen in 12/2026, cause not found) fails here and names what kept it alive. unref: this timer alone never holds the process.
setTimeout(() => { console.error(`still running after 120 s, kept alive by: ${process.getActiveResourcesInfo().join(', ')}`); process.exit(1); }, 120_000).unref();
const SECRET = 'correct horse battery staple';
const vectors = JSON.parse(readFileSync(new URL('../../contracts/web/web-login-challenge-vectors-v1.json', import.meta.url), 'utf8'));
const json = (status, body, headers = {}) => new Response(body === undefined ? null : JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', ...headers } });
const memoryStore = () => { const m = new Map(); return { get: async k => m.get(k), put: async (k, v) => void m.set(k, v), delete: async k => void m.delete(k) }; };
const sha256 = async bytes => new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
const WORK = { v: 1, id: vectors.browser.work[0].id, kind: 'work', expiresInSeconds: 300, work: { bits: 8 } };
const LOGIN = { method: 'POST', path: '/api/login' };
const PAY = { method: 'POST', path: '/api/pay' };

function server(routes) {
  const seen = [];
  const fetchImpl = async request => {
    const r = request instanceof Request ? request : new Request(request, arguments[1]);
    const key = `${r.method} ${new URL(r.url).pathname}`;
    const entry = { key, headers: Object.fromEntries(r.headers), body: await r.clone().text(), url: r.url };
    seen.push(entry);
    if (!routes[key]) return json(404, { code: 'not-found' });
    return routes[key](r, seen.filter(s => s.key === key).length, entry);
  };
  return { seen, of: key => seen.filter(s => s.key === key), fetchImpl: (input, init) => fetchImpl(input instanceof Request ? input : new Request(input, init)) };
}

function sessionRoutes(extra = {}) {
  let n = 0;
  return { 'POST /api/sentomaru/session/key': () => json(200, { outcome: 'registered' }), 'POST /api/sentomaru/session/nonce': () => json(200, { nonce: `n-${++n}` }), ...extra };
}

function make(routes, use, options = {}) {
  const s = server(routes);
  const events = [];
  const shield = createSentomaruShield({ apiOrigin: API, use, fetchImpl: s.fetchImpl, onEvent: e => events.push(e), messages: messages.ptBR, ...options });
  return { ...s, shield, events, codes: () => events.map(e => e.code) };
}
const post = (shield, path, body, init = {}) => shield.fetch(API + path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body), ...init });

// ---------------------------------------------------------------------------------------------------------------------------------------------------- work

test('work: the contract vectors, and SHA-256 equal to WebCrypto over every tail length', async () => {
  const solve = createWorkSolver();
  for (const w of vectors.browser.work) assert.equal(await solve({ id: w.id, bits: w.bits }), w.solution);
  for (let length = 16; length <= 128; length += 7) {
    const id = 'a'.repeat(length);
    const n = createWorkSearch(id, 8)(0, 1 << 14);
    const lead = async k => (await sha256(new TextEncoder().encode(`sentomaru-login-work-v1:${id}:${k}`)))[0];
    assert.equal(await lead(n), 0, `id of ${length}`);
    for (let k = Math.max(0, n - 20); k < n; k++) assert.notEqual(await lead(k), 0, `an earlier solution was missed, id of ${length}`);
  }
});

test('work: gives the thread back between slices and stops when aborted', async () => {
  // Order, not time: the timer aborts at its third turn. A search that kept the thread would reach the solution of this id, past 5 million numbers, before any turn.
  const controller = new AbortController();
  let ticks = 0;
  const timer = setInterval(() => { if (++ticks === 3) controller.abort(); }, 1);
  // In finally: an interval left behind by a failed assertion kept the process alive for ever, and the failure was never told.
  try { assert.equal(await createWorkSolver()({ id: 'late-solution-example-135', bits: 20, signal: controller.signal }), null); } finally { clearInterval(timer); }
  assert.ok(ticks >= 3, `only ${ticks} turns`);
});

function workerScope({ start = true, origin = API, policies = [] } = {}) {
  return {
    location: { href: `${origin}/`, origin },
    trustedTypes: { createPolicy: (name, rules) => { policies.push(name); return rules; } },
    Worker: class {
      constructor(url, options) { this.url = url; assert.equal(options.type, 'module'); }
      postMessage({ id, bits }) {
        if (!start) { queueMicrotask(() => this.onerror({})); return; }
        queueMicrotask(() => { this.onmessage({ data: 'ready' }); this.onmessage({ data: createWorkSearch(id, bits)(0, 1 << 12) }); });
      }
      terminate() { this.ended = true; }
    },
  };
}

test('work: two solvers of one page share the Trusted Types policy, and each address is allowed only when given', async () => {
  const [w] = vectors.browser.work;
  const names = [];
  const scope = workerScope();
  let policy;
  scope.trustedTypes = { createPolicy: (name, rules) => { if (names.includes(name)) throw new TypeError('duplicate'); names.push(name); return (policy = rules); } };
  let fallbacks = 0;
  for (const worker of ['/a.mjs', '/b.mjs']) assert.equal(await createWorkSolver({ worker, scope, onWorkerUnavailable: () => { fallbacks++; } })(w), w.solution);
  assert.deepEqual([names, fallbacks], [['sentomaru'], 0]);
  assert.throws(() => policy.createScriptURL(`${API}/c.mjs`), TypeError);
});

test('work: a relative worker address follows <base>', async () => {
  const [w] = vectors.browser.work;
  const scope = workerScope();
  const urls = [];
  scope.location.href = `${API}/conta/pedidos`;
  scope.document = { baseURI: `${API}/` };
  scope.trustedTypes = undefined;
  scope.Worker = class extends scope.Worker { constructor(url, options) { super(url, options); urls.push(String(url)); } };
  assert.equal(await createWorkSolver({ worker: 'sdk/w.mjs', scope })(w), w.solution);
  assert.deepEqual(urls, [`${API}/sdk/w.mjs`]);
});

test('work: a worker of the page origin is used, with the Trusted Types policy; a blocked or foreign one falls back to the slices and says so', async () => {
  const [w] = vectors.browser.work;
  const policies = [];
  let fallbacks = 0;
  const onWorkerUnavailable = () => { fallbacks++; };
  assert.equal(await createWorkSolver({ worker: '/w.mjs', scope: workerScope({ policies }), onWorkerUnavailable })(w), w.solution);
  assert.deepEqual([policies, fallbacks], [['sentomaru'], 0]);
  const blocked = createWorkSolver({ worker: '/w.mjs', scope: workerScope({ start: false }), onWorkerUnavailable });
  assert.equal(await blocked(w), w.solution);
  assert.equal(await blocked(w), w.solution);
  assert.equal(fallbacks, 1, 'not tried again');
  assert.equal(await createWorkSolver({ worker: 'https://cdn.example.test/w.mjs', scope: workerScope(), onWorkerUnavailable })(w), w.solution);
  assert.equal(fallbacks, 2);
});

// ----------------------------------------------------------------------------------------------------------------------------------------- login challenge

test('login: every response vector of the contract is solved or delivered as it says', async () => {
  for (const v of vectors.browser.responses) {
    const { shield, of } = make({ 'POST /api/login': (r, n) => (n === 1 ? json(v.status, v.body) : json(200, { ok: true })) },
      [loginChallenge({ routes: [LOGIN], external: { turnstile: async () => '0.token_A-b.c' } })]);
    const response = await post(shield, '/api/login', { password: SECRET });
    const sent = of('POST /api/login');
    if (v.action === 'deliver') {
      assert.equal(sent.length, 1, v.name);
      assert.equal(response.status, v.status, v.name);
      assert.deepEqual(await response.json(), v.body, `${v.name}: the page still reads the body`);
    } else {
      assert.equal(sent.length, 2, v.name);
      assert.equal(sent[1].body, sent[0].body, v.name);
      const header = sent[1].headers[vectors.headerName.toLowerCase()];
      if (v.action === 'solve-external') assert.equal(header, vectors.browser.external[0].header);
      else assert.equal(header, vectors.browser.work.find(w => w.bits === v.body.challenge.work.bits).header);
    }
  }
});

test('login: one repetition only, the wrong password after a solved challenge is delivered, and an external failure is never exchanged for work', async () => {
  const always = make({ 'POST /api/login': () => json(403, { code: 'login-challenge-required', challenge: WORK }) }, [loginChallenge({ routes: [LOGIN] })]);
  assert.equal((await post(always.shield, '/api/login', {})).status, 403);
  assert.equal(always.of('POST /api/login').length, 2);
  assert.deepEqual(always.codes(), ['login-challenge-started', 'login-challenge-solved', 'login-challenge-failed']);

  const wrong = make({ 'POST /api/login': (r, n) => (n === 1 ? json(403, { code: 'login-challenge-required', challenge: WORK }) : json(401, { code: 'login-refused' })) }, [loginChallenge({ routes: [LOGIN] })]);
  assert.equal((await post(wrong.shield, '/api/login', {})).status, 401);
  assert.equal(wrong.of('POST /api/login').length, 2);

  const externalBody = { code: 'login-challenge-required', challenge: { v: 1, id: WORK.id, kind: 'external', expiresInSeconds: 300, external: { provider: 'turnstile' }, work: { bits: 8 } } };
  for (const external of [undefined, { turnstile: async () => { throw new Error('closed'); } }, { turnstile: async () => null }, { turnstile: async () => 'bad token\r\n' }]) {
    const { shield, of } = make({ 'POST /api/login': () => json(403, externalBody) }, [loginChallenge({ routes: [LOGIN], external })]);
    assert.equal((await post(shield, '/api/login', {})).status, 403);
    assert.equal(of('POST /api/login').length, 1);
  }
});

test('login: cancel() from the event and the time limit give the 403 back; the request signal rejects as fetch does', async () => {
  const hard = { ...WORK, work: { bits: 20 } };
  const routes = { 'POST /api/login': () => json(403, { code: 'login-challenge-required', challenge: hard }) };
  const external = { turnstile: ({ signal }) => new Promise((_, reject) => signal.addEventListener('abort', () => reject(signal.reason))) };
  const never = { 'POST /api/login': () => json(403, { code: 'login-challenge-required', challenge: { ...WORK, kind: 'external', external: { provider: 'turnstile' } } }) };

  const events = [];
  const cancelled = make(routes, [loginChallenge({ routes: [LOGIN] })], { onEvent: e => { events.push(e); e.cancel?.(); } });
  assert.equal((await post(cancelled.shield, '/api/login', {})).status, 403);
  assert.equal(events.at(-1).reason, 'cancelled');

  const late = make(never, [loginChallenge({ routes: [LOGIN], external, timeoutMs: 30 })]);
  assert.equal((await post(late.shield, '/api/login', {})).status, 403);
  assert.equal(late.events.at(-1).reason, 'timeout');

  const controller = new AbortController();
  const aborted = make(never, [loginChallenge({ routes: [LOGIN], external })], { onEvent: () => setTimeout(() => controller.abort(), 5) });
  await assert.rejects(post(aborted.shield, '/api/login', {}, { signal: controller.signal }), { name: 'AbortError' });
  assert.equal(aborted.of('POST /api/login').length, 1);
});

test('login: 429 is not repeated and its wait reaches the page', async () => {
  const { shield, events, of } = make({ 'POST /api/login': () => json(429, { code: 'login-throttled', retryAfterSeconds: 540 }, { 'Retry-After': '540' }) }, [loginChallenge({ routes: [LOGIN] })]);
  assert.equal((await post(shield, '/api/login', {})).status, 429);
  assert.equal(of('POST /api/login').length, 1);
  assert.deepEqual(events.map(e => [e.code, e.retryAfterSeconds, e.message]), [['login-throttled', 540, messages.ptBR['login-throttled']]]);
});

test('login: the password is in no event, error, console line or URL, whatever happens', async () => {
  const printed = [];
  const originals = {};
  for (const name of ['log', 'info', 'warn', 'error', 'debug']) { originals[name] = console[name]; console[name] = (...a) => printed.push(a); }
  const collected = [];
  const flat = value => { const out = []; const walk = (v, depth) => { if (depth > 6 || v == null) return; if (typeof v !== 'object') { out.push(String(v)); return; }
    if (ArrayBuffer.isView(v) || v instanceof ArrayBuffer) { out.push(new TextDecoder().decode(v)); return; }
    for (const k of Reflect.ownKeys(v)) { try { out.push(String(k)); walk(v[k], depth + 1); } catch { /* getter */ } } }; walk(value, 0); return out.join('\n'); };
  try {
    const answers = [
      () => json(403, { code: 'login-challenge-required', challenge: WORK }), () => json(403, { code: 'login-challenge-required', challenge: { v: 9 } }),
      () => json(429, { code: 'login-throttled' }), () => { throw new TypeError('network down'); }, () => new Response('<html>', { status: 403 }),
    ];
    for (const onEvent of [e => collected.push(e), undefined, () => { throw new Error('page handler'); }]) {
      for (const answer of answers) {
        const { shield, seen } = make(sessionRoutes({ 'POST /api/login': answer, 'POST /api/sentomaru/session/nonce': () => json(500, {}) }),
          [loginChallenge({ routes: [LOGIN] }), signing({ routes: [{ ...LOGIN, path: '/api/signed-login' }], store: memoryStore() })], { onEvent });
        for (const path of ['/api/login', '/api/signed-login']) {
          await post(shield, path, { user: 'ana', password: SECRET }).catch(e => collected.push(e, e.cause, e.stack));
        }
        for (const s of seen) { assert.ok(!s.url.includes(SECRET)); if (s.key.includes('/api/sentomaru/')) assert.ok(!s.body.includes(SECRET)); }
      }
    }
  } finally { Object.assign(console, originals); }
  assert.ok(collected.length > 5 && printed.length > 0);
  const known = ['type', 'code', 'message', 'route', 'reason', 'retryAfterSeconds', 'kind', 'cancel'];
  for (const event of collected.filter(e => e?.type)) assert.deepEqual(Object.keys(event).filter(k => !known.includes(k)), []);
  assert.ok(!flat(collected).includes(SECRET));
  assert.ok(!flat(printed).includes(SECRET));
});

test('login: the bytes of the body are wiped after the repetition, and nothing of the shield keeps the body alive', async () => {
  setFlagsFromString('--expose-gc');
  const gc = runInNewContext('gc');
  const wiped = [];
  const read = Request.prototype.arrayBuffer;
  Request.prototype.arrayBuffer = async function () { const buffer = await read.call(this); wiped.push(buffer); return buffer; };
  const kept = [];
  let shield, of, body;
  try {
    ({ shield, of } = make({ 'POST /api/login': (r, n) => (n % 2 ? json(403, { code: 'login-challenge-required', challenge: WORK }) : json(200, {})) },
      [loginChallenge({ routes: [LOGIN] })], { onEvent: e => kept.push(e) })); // the page keeps every event
    await post(shield, '/api/login', { password: SECRET });
  } finally { Request.prototype.arrayBuffer = read; }
  assert.equal(of('POST /api/login').length, 2);
  assert.ok(of('POST /api/login')[1].body.includes(SECRET), 'the repetition had the whole body');
  assert.equal(wiped.length, 1);
  assert.ok(new Uint8Array(wiped[0]).every(b => b === 0));

  // Angular: the request object is the application's; after the answer, only the application may hold it.
  const interceptor = shield.angular(Observable);
  const run = () => {
    const req = angularRequest('POST', `${API}/api/login`, { password: SECRET });
    body = new WeakRef(req.body);
    let n = 0;
    return collect(interceptor(req, () => new Observable(s => { if (n++) { s.next({ status: 200 }); s.complete(); } else s.error({ status: 403, error: { code: 'login-challenge-required', challenge: WORK } }); })));
  };
  assert.equal((await run()).values.length, 1);
  for (let i = 0; i < 20 && body.deref(); i++) { await new Promise(r => setTimeout(r, 5)); gc(); }
  assert.equal(body.deref(), undefined);
  assert.ok(kept.length >= 4);
});

// ------------------------------------------------------------------------------------------------------------------------------------------------ signing

async function verifies(entry, publicKeyBase64) {
  const key = await crypto.subtle.importKey('spki', Uint8Array.from(atob(publicKeyBase64), c => c.charCodeAt(0)), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  const url = new URL(entry.url);
  const digest = `sha-256=:${btoa(String.fromCharCode(...await sha256(new TextEncoder().encode(entry.body))))}:`;
  assert.equal(entry.headers['content-digest'], digest);
  const unwrap = v => v.slice(v.indexOf('=') + 1);
  const base = ['"@method": POST', `"@authority": ${url.host}`, `"@path": ${url.pathname}`, `"@query": ?${url.search.slice(1)}`, `"content-digest": ${digest}`,
    `"@signature-params": ${unwrap(entry.headers['signature-input'])}`].join('\n');
  return crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, Uint8Array.from(atob(unwrap(entry.headers.signature).slice(1, -1)), c => c.charCodeAt(0)), new TextEncoder().encode(base));
}

test('signing: only the listed routes of the API origin are signed; the key is registered once; every request has its own nonce', async () => {
  const { shield, of, seen } = make(sessionRoutes({ 'POST /api/pay': () => json(200, {}), 'POST /api/other': () => json(200, {}) }), [signing({ routes: [PAY], store: memoryStore() })]);
  await Promise.all([post(shield, '/api/pay?x=1', { a: 1 }), post(shield, '/api/pay', { a: 2 })]);
  await post(shield, '/api/other', {});
  await shield.fetch('https://other.example.test/api/pay', { method: 'POST', body: 'x' });
  const { publicKey } = JSON.parse(of('POST /api/sentomaru/session/key')[0].body);
  assert.equal(of('POST /api/sentomaru/session/key').length, 1);
  const paid = of('POST /api/pay').filter(e => e.url.startsWith(API));
  for (const entry of paid) assert.ok(await verifies(entry, publicKey));
  assert.equal(new Set(paid.map(e => e.headers['signature-input'].match(/nonce="([^"]+)"/)[1])).size, 2);
  for (const e of seen.filter(e => e.key === 'POST /api/other' || e.url.startsWith('https://other'))) assert.equal(e.headers.signature, undefined);
});

test('signing: a new backend session asks for the key again, once', async () => {
  let known = false, n = 0;
  const { shield, of } = make({
    'POST /api/sentomaru/session/key': (r, count) => { known = count > 1; return json(200, {}); },
    'POST /api/sentomaru/session/nonce': () => (known ? json(200, { nonce: `n-${++n}` }) : json(409, { code: 'session-key-unregistered' })),
    'POST /api/pay': () => json(200, {}),
  }, [signing({ routes: [PAY], store: memoryStore() })]);
  assert.equal((await post(shield, '/api/pay', {})).status, 200);
  assert.equal(of('POST /api/sentomaru/session/key').length, 2);
});

test('signing: a key the account replaced is forgotten, and the next login registers another', async () => {
  const { shield, of, events } = make(sessionRoutes({ 'POST /api/sentomaru/session/key': (r, n) => (n === 1 ? json(409, { code: 'session-key-replaced' }) : json(200, {})), 'POST /api/pay': () => json(200, {}) }),
    [signing({ routes: [PAY], store: memoryStore() })]);
  await assert.rejects(post(shield, '/api/pay', {}), SentomaruSigningError);
  assert.equal(events[0].reason, 'session-key-replaced');
  await shield.session.start();
  const [a, b] = of('POST /api/sentomaru/session/key').map(e => JSON.parse(e.body).keyId);
  assert.notEqual(a, b);
});

/** A page at `href`, with `base` as its <base href>. */
async function onPage(href, base, run) {
  const before = Object.getOwnPropertyDescriptor(globalThis, 'location');
  Object.defineProperty(globalThis, 'location', { configurable: true, value: new URL(href) });
  globalThis.document = { baseURI: new URL(base ?? href, href).href };
  try { await run(); } finally {
    delete globalThis.document;
    if (before) Object.defineProperty(globalThis, 'location', before); else delete globalThis.location;
  }
}

/** Node 22 has no navigator.locks: the smallest one, first come, first served, by name. */
async function withLocks(run) {
  const saved = Object.getOwnPropertyDescriptor(globalThis, 'navigator'), turns = new Map(), names = [];
  const request = (name, { signal }, work) => {
    names.push(name);
    const before = turns.get(name) ?? Promise.resolve();
    const gone = new Promise((_, reject) => signal.addEventListener('abort', () => reject(signal.reason)));
    const mine = Promise.race([before, gone]).then(() => work());
    turns.set(name, Promise.all([before, mine.catch(() => {})]));
    return mine;
  };
  Object.defineProperty(globalThis, 'navigator', { configurable: true, value: { locks: { request } } });
  try { return await run(names); } finally { if (saved) Object.defineProperty(globalThis, 'navigator', saved); else delete globalThis.navigator; }
}
/** A backend session that takes the first key it sees and no other, as the contract says. */
function oneKeySession() {
  const state = { key: null, replaced: null };
  return { state, routes: sessionRoutes({
    'POST /api/sentomaru/session/key': async r => { const { keyId } = await r.json(); if (state.replaced === keyId) return json(409, { code: 'session-key-replaced' }); state.key ??= keyId; return state.key === keyId ? json(200, {}) : json(403, { code: 'session-key-login-required' }); },
    'POST /api/sentomaru/session/nonce': async r => ((await r.json()).keyId === state.key ? json(200, { nonce: 'n-1' }) : json(409, { code: 'session-key-unregistered' })),
    'POST /api/pay': r => json(r.headers.get('Signature-Input')?.includes(`"${state.key}"`) ? 200 : 400, {}),
  }) };
}
const slowStore = () => { const m = memoryStore(), later = () => new Promise(r => setTimeout(r, 2)); return { get: async k => { await later(); return m.get(k); }, put: async (k, v) => { await later(); await m.put(k, v); }, delete: async k => { await later(); await m.delete(k); } }; };

test('signing: two shields that find no key at the same time share one', () => withLocks(async names => {
  const { routes, state } = oneKeySession(), store = slowStore();
  const two = [0, 1].map(() => make(routes, [signing({ routes: [PAY], store })]));
  assert.deepEqual(await Promise.all(two.map(async t => (await post(t.shield, '/api/pay', {})).status)), [200, 200]);
  assert.deepEqual(two.flatMap(t => t.codes()), []);
  assert.equal(new Set(names).size, 1);
  assert.ok(state.key);
}));

test('signing: a shield whose key is no longer the stored one takes the stored one, once, and never deletes the key of another', () => withLocks(async () => {
  const { routes, state } = oneKeySession(), store = slowStore();
  const [a, b] = [0, 1].map(() => make(routes, [signing({ routes: [PAY], store })]));
  for (const t of [a, b]) assert.equal((await post(t.shield, '/api/pay', {})).status, 200);
  // The account replaced the key; each one logs in again, and the first makes another key.
  Object.assign(state, { replaced: state.key, key: null });
  await assert.rejects(a.shield.session.start(), { code: 'session-key-replaced' });
  await a.shield.session.start();
  const made = state.key;
  await assert.rejects(b.shield.session.start(), { code: 'session-key-replaced' });
  for (const t of [b, a]) assert.equal((await post(t.shield, '/api/pay', {})).status, 200);
  assert.equal(state.key, made, 'the new key was not deleted');

  // Another shield forgot the key and the session has the new one.
  await a.shield.session.end({ forgetKey: true });
  state.key = null;
  await a.shield.session.start();
  assert.equal((await post(b.shield, '/api/pay', {})).status, 200);
  assert.ok(!b.codes().includes('session-key-login-required'));

  // The session has a key that nobody here holds: one try, and the page is told.
  state.key = 'wk-of-someone-else';
  const before = b.of('POST /api/sentomaru/session/key').length;
  await assert.rejects(b.shield.session.start(), { code: 'session-key-login-required' });
  assert.equal(b.of('POST /api/sentomaru/session/key').length, before + 1);
  assert.ok(b.codes().includes('session-key-login-required'));
}));

test('signing: the turn has the name of the database, whether it is given or is the default', () => withLocks(async names => {
  const { routes } = oneKeySession(), store = slowStore();
  const all = [{}, { database: '' }, { database: 'sentomaru-web' }].map(o => make(routes, [signing({ routes: [PAY], store, ...o })]));
  assert.deepEqual(await Promise.all(all.map(async t => (await post(t.shield, '/api/pay', {})).status)), [200, 200, 200]);
  assert.equal(new Set(names).size, 1);
  await post(make(oneKeySession().routes, [signing({ routes: [PAY], store: slowStore(), database: 'other' })]).shield, '/api/pay', {});
  assert.equal(new Set(names).size, 2);
}));

test('signing: a lock that is held or refused does not stop the signature, and the wait counts in the time limit of the request', () => withLocks(async () => {
  const { locks } = globalThis.navigator;
  const pay = options => { const t = make(oneKeySession().routes, [signing({ routes: [PAY], store: memoryStore(), ...options })]); return post(t.shield, '/api/pay', {}); };
  let release;
  const holder = locks.request('sentomaru-web-shield:sentomaru-web', { signal: new AbortController().signal }, () => new Promise(r => { release = r; }));
  await assert.rejects(pay({ timeoutMs: 50 }), e => e instanceof SentomaruSigningError && e.message.endsWith('timeout'));
  assert.equal((await pay({})).status, 200); // after 2 s, with the lock still held
  release();
  await holder;

  const refusals = [() => Promise.reject(new DOMException('no', 'SecurityError')), () => { throw new DOMException('no', 'SecurityError'); }];
  for (const request of refusals) { locks.request = request; assert.equal((await pay({})).status, 200); }
  // A failure of the work itself is not a refusal of the lock: it is not done again.
  let reads = 0;
  locks.request = async (name, options, work) => work();
  await assert.rejects(pay({ store: { get: async () => { reads++; throw new Error('SecurityError'); } } }), SentomaruSigningError);
  assert.equal(reads, 1);
}));

test('signing: when the stored key was replaced by the account too, it is forgotten, and the next login makes another', () => withLocks(async () => {
  const { routes, state } = oneKeySession(), store = slowStore();
  const [a, b] = [0, 1].map(() => make(routes, [signing({ routes: [PAY], store })]));
  for (const t of [a, b]) assert.equal((await post(t.shield, '/api/pay', {})).status, 200);
  await a.shield.session.end({ forgetKey: true });
  state.key = null;
  await a.shield.session.start();
  const dead = state.key; // the stored one; b still has the first in memory
  Object.assign(state, { replaced: dead, key: 'wk-of-someone-else' });
  await assert.rejects(b.shield.session.start(), { code: 'session-key-replaced' });
  assert.equal(await store.get('session'), undefined);
  state.key = null;
  await b.shield.session.start();
  assert.notEqual(state.key, dead);
}));

test('a relative address is resolved as the browser does, with and without <base>, in the three transports', async () => {
  for (const [base, relative] of [['/', 'api/pay'], [undefined, '../api/pay'], ['/loja/', '../api/pay']]) {
    await onPage(`${API}/conta/pedidos`, base, async () => {
      const { shield, of } = make(sessionRoutes({ 'POST /api/pay': () => json(200, {}) }), [signing({ routes: [PAY], store: memoryStore() })]);
      assert.equal((await shield.fetch(relative, { method: 'POST', body: '{}' })).status, 200, String(base));
      assert.ok(of('POST /api/pay')[0].headers.signature, `fetch, base ${base}`);
      let sent;
      const instance = { defaults: { adapter: async config => { sent = config.headers; return { status: 200, headers: {}, data: {} }; } }, getUri: config => config.url };
      shield.axios(instance);
      await instance.defaults.adapter({ method: 'post', url: relative, data: '{}', headers: {} });
      assert.ok(sent.Signature, `axios, base ${base}`);
      let headers;
      const request = { method: 'POST', url: relative, urlWithParams: relative, body: '{}', serializeBody: () => '{}', clone: ({ setHeaders }) => ({ ...request, headers: (headers = setHeaders) }) };
      await new Promise((resolve, reject) => shield.angular(Observable)(request, () => new Observable(s => { s.next({ type: 4, status: 200 }); s.complete(); })).subscribe({ next() {}, error: reject, complete: resolve }));
      assert.ok(headers.Signature, `angular, base ${base}`);
    });
  }
});

/** A backend that follows the contract: a key is accepted only near a login, and each login is another session. */
function sessionServer(extra = {}) {
  const state = { open: true, known: false };
  return {
    state,
    routes: sessionRoutes({
      'POST /api/login': () => { state.open = true; state.known = false; return json(200, {}); },
      'POST /api/pay': () => json(200, {}),
      'POST /api/sentomaru/session/key': () => { if (!state.open) return json(403, { code: 'session-key-login-required' }); state.known = true; return json(200, { outcome: 'registered' }); },
      'POST /api/sentomaru/session/nonce': () => (state.known ? json(200, { nonce: 'n-1' }) : json(409, { code: 'session-key-unregistered' })),
      ...extra,
    }),
  };
}
const settle = () => new Promise(r => setTimeout(r, 20));
const KEY = 'POST /api/sentomaru/session/key';

test('session: an accepted login registers the key at once, and again at every login on the same page', async () => {
  const { state, routes } = sessionServer();
  const { shield, of, codes } = make(routes, [loginChallenge({ routes: [LOGIN] }), signing({ routes: [PAY], store: memoryStore() })]);
  for (const login of [1, 2]) {
    assert.equal((await post(shield, '/api/login', {})).status, 200);
    await settle();
    assert.equal(of(KEY).length, login);
    state.open = false; // more than 900 s later
    assert.equal((await post(shield, '/api/pay', {})).status, 200);
  }
  // The session ended by itself: the page is told once per request, by name, and nothing is repeated.
  state.known = false;
  const before = of(KEY).length;
  await assert.rejects(post(shield, '/api/pay', {}), SentomaruSigningError);
  assert.equal(of(KEY).length, before + 1);
  assert.deepEqual(codes(), ['signing-failed', 'session-key-login-required']);
  await settle();
  assert.equal(of(KEY).length, before + 1);
});

test('session: start() always registers again, and says when a login is needed', async () => {
  const { state, routes } = sessionServer();
  const { shield, of, codes } = make(routes, [signing({ routes: [PAY], store: memoryStore() })]);
  await shield.session.start();
  await shield.session.start();
  assert.equal(of(KEY).length, 2);
  state.open = false;
  await assert.rejects(shield.session.start(), e => e.code === 'session-key-login-required');
  assert.deepEqual(codes(), ['session-key-login-required']);
});

test('session: a refused login registers nothing, and a failed registration does not touch the accepted one', async () => {
  const refused = make(sessionServer({ 'POST /api/login': () => json(401, { code: 'login-refused' }) }).routes, [signing({ routes: [PAY], store: memoryStore() }), loginChallenge({ routes: [LOGIN] })]);
  assert.equal((await post(refused.shield, '/api/login', {})).status, 401);
  await settle();
  assert.equal(refused.of(KEY).length, 0);
  const down = make(sessionServer({ [KEY]: () => json(503, { code: 'unavailable' }) }).routes, [signing({ routes: [PAY], store: memoryStore() }), loginChallenge({ routes: [LOGIN] })]);
  assert.equal((await post(down.shield, '/api/login', {})).status, 200);
  await settle();
  assert.deepEqual(down.events.map(e => [e.type, e.code, e.reason]), [['info', 'session-key-not-registered', 'unavailable']]);
});

test('session: a late failure of the registration before the login does not discard the one after it', async () => {
  let fail;
  const { shield, of } = make(sessionRoutes({ 'POST /api/pay': () => json(200, {}), [KEY]: (r, n) => (n === 1 ? new Promise(resolve => { fail = () => resolve(json(503, { code: 'unavailable' })); }) : json(200, {})) }),
    [signing({ routes: [PAY], store: memoryStore() })]);
  const old = assert.rejects(shield.session.start());
  await settle();
  await shield.session.start();
  fail();
  await old;
  assert.equal((await post(shield, '/api/pay', {})).status, 200);
  assert.equal(of(KEY).length, 2);
});

test('headers: asked for each call of the shield, only for the API origin, and never shown', async () => {
  const TOKEN = 'token-never-shown';
  let turn = 0;
  const asked = [];
  const auth = r => (r.headers.get('authorization')?.startsWith(TOKEN) && r.headers.get('x-tenant') === 'a' ? null : json(401, { code: 'session-required' }));
  const { shield, seen, events } = make(sessionRoutes({
    [KEY]: r => auth(r) ?? json(200, {}), 'POST /api/sentomaru/session/nonce': r => auth(r) ?? json(200, { nonce: 'n' }), 'POST /api/pay': () => json(200, {}), 'POST /other': () => json(200, {}),
  }), [signing({ routes: [PAY], store: memoryStore() })], {
    headers: async call => { asked.push(call); return { Authorization: `${TOKEN}-${++turn}`, 'X-Tenant': 'a', 'X-Absent': undefined, 'Content-Type': 'text/plain' }; },
  });
  assert.equal((await post(shield, '/api/pay', {})).status, 200);
  await shield.fetch('https://other.example.test/other', { method: 'POST' });
  const own = seen.filter(s => s.key.includes('/api/sentomaru/'));
  assert.deepEqual(own.map(s => s.headers.authorization), [`${TOKEN}-1`, `${TOKEN}-2`]);
  assert.ok(own.every(s => s.headers['content-type'] === 'application/json' && !('x-absent' in s.headers)));
  assert.ok(seen.filter(s => !own.includes(s)).every(s => !('authorization' in s.headers)), 'the requests of the page are not touched');
  assert.deepEqual(asked[0], { method: 'POST', path: '/api/sentomaru/session/key' });
  assert.deepEqual(events, []);
});

test('headers: a failure or an invalid value holds the request with a code, without the value', async () => {
  const lines = [];
  const saved = { warn: console.warn, error: console.error };
  console.warn = console.error = (...a) => lines.push(a.join(' '));
  try {
    for (const headers of [() => { throw new Error('token-never-shown'); }, () => ({ Authorization: 'token-never-shown\n' + 'x' })]) {
      const { shield, seen, events } = make(sessionRoutes(), [signing({ routes: [PAY], store: memoryStore() })], { headers });
      await assert.rejects(post(shield, '/api/pay', {}), e => { lines.push(e.message, e.stack, String(e.cause)); return e instanceof SentomaruSigningError; });
      assert.equal(seen.length, 0);
      assert.equal(events[0].reason, 'headers-failed');
      lines.push(JSON.stringify(events));
    }
    assert.ok(!lines.join('\n').includes('token-never-shown'));
  } finally { Object.assign(console, saved); }
});

test('signing: a failure holds the request by default; failClosed false sends it and says so; both can be set per route, with its own time limit', async () => {
  const slow = sessionRoutes({ 'POST /api/sentomaru/session/nonce': () => new Promise(() => {}), 'POST /api/pay': () => json(200, {}), 'POST /api/pix-key': () => json(200, {}) });
  const { shield, events, of } = make(slow, [signing({ store: memoryStore(), timeoutMs: 60, routes: [PAY, { method: 'POST', path: '/api/pix-key', failClosed: false, timeoutMs: 20 }] })]);
  await assert.rejects(post(shield, '/api/pay', {}), e => e instanceof SentomaruSigningError && e.code === 'signing-failed' && e.message.endsWith('timeout'));
  assert.equal(of('POST /api/pay').length, 0, 'nothing left the page');
  assert.equal((await post(shield, '/api/pix-key', { k: 1 })).status, 200);
  assert.equal(of('POST /api/pix-key')[0].headers.signature, undefined);
  assert.deepEqual(events.map(e => [e.type, e.code, e.route, e.reason]), [['error', 'signing-failed', 'POST /api/pay', 'timeout'], ['error', 'sent-unsigned', 'POST /api/pix-key', 'timeout']]);
  // The limit of the route, not the general one, which would hold this for an hour.
  const own = make(slow, [signing({ store: memoryStore(), timeoutMs: 3_600_000, routes: [{ ...PAY, timeoutMs: 20 }] })]);
  await assert.rejects(post(own.shield, '/api/pay', {}), e => e.message.endsWith('timeout'));
});

test('signing: a broken key store holds only the signed route; the login goes on', async () => {
  const store = { get: async () => { throw new Error('SecurityError'); }, put: async () => {}, delete: async () => {} };
  const { shield } = make(sessionRoutes({ 'POST /api/pay': () => json(200, {}), 'POST /api/login': () => json(200, {}) }), [signing({ routes: [PAY], store }), loginChallenge({ routes: [LOGIN] })]);
  await assert.rejects(post(shield, '/api/pay', {}), SentomaruSigningError);
  assert.equal((await post(shield, '/api/login', {})).status, 200);
});

test('signing: one caller giving up does not break the registration another one waits for', async () => {
  const controller = new AbortController();
  const { shield } = make(sessionRoutes({
    'POST /api/sentomaru/session/key': async () => { await new Promise(r => setTimeout(r, 30)); return json(200, {}); }, 'POST /api/pay': () => json(200, {}),
  }), [signing({ routes: [PAY], store: memoryStore() })]);
  const first = assert.rejects(post(shield, '/api/pay', {}, { signal: controller.signal }), { name: 'AbortError' });
  const second = post(shield, '/api/pay', {});
  setTimeout(() => controller.abort(), 5);
  await first;
  assert.equal((await second).status, 200);
});

// ------------------------------------------------------------------------------------------------------------------------------------------------ step-up

const STEP_ID = 'a'.repeat(64);
const HELD = { code: 'challenge-required', challengeKind: 'step_up', operation: 'checkout', stepUp: { id: STEP_ID, expiresInSeconds: 300 } };

async function issue({ operation = 'checkout', payload = 'checkout\n100.00', ids }) {
  const nonce = 'AAAAAAAAAAAAAAAAAAAAAA';
  const base = { scope: 'org/shop/hml', subjectRef: 'u-1', operation, operationId: 'op-1', nonce, payload };
  const { challengeBase64Url } = await buildTransactionalPresenceChallenge(base);
  return { ...base, challenge: challengeBase64Url, rpId: 'shop.example.test', allowCredentialIds: ids };
}

async function withAuthenticator(options, run) {
  const soft = createSoftAuthenticator({ origin: API, ...options });
  const credentials = soft.credentials ?? soft;
  const saved = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  Object.defineProperty(globalThis, 'navigator', { configurable: true, value: { credentials } });
  globalThis.PublicKeyCredential = soft.PublicKeyCredential ?? class {};
  try { return await run(soft); } finally {
    if (saved) Object.defineProperty(globalThis, 'navigator', saved); else delete globalThis.navigator;
    delete globalThis.PublicKeyCredential;
  }
}

function presenceRoutes(ids, extra = {}) {
  return sessionRoutes({
    'POST /api/sentomaru/presence/registration': () => json(200, { registrationId: 'r-1', challenge: 'A'.repeat(43), rpId: 'shop.example.test', rpName: 'Shop', userHandle: 'AQIDBA', userName: 'account', excludeCredentialIds: [] }),
    'POST /api/sentomaru/presence/credentials': async r => { ids.push((await r.json()).credentialId); return json(200, { outcome: 'registered' }); },
    'POST /api/sentomaru/step-up/challenge': async () => json(200, await issue({ ids })),
    'POST /api/sentomaru/step-up/complete': () => json(204),
    'POST /api/sentomaru/presence/challenge': async r => { const { operation, input } = await r.json(); return json(200, await issue({ operation, payload: `${operation}\n${input.total}`, ids })); },
    'POST /api/pay': (r, n) => (n === 1 ? json(401, HELD) : json(200, { paid: true })),
    ...extra,
  });
}

test('step-up: the held request is confirmed by passkey and repeated once, with the same body, a new nonce and a new signature', () => withAuthenticator({}, async () => {
  const ids = [], reviewed = [];
  const { shield, of, codes } = make(presenceRoutes(ids), [signing({ routes: [PAY], store: memoryStore() }), stepUp({ review: r => { reviewed.push([r.operation, r.text]); return true; } })]);
  await shield.presence.register();
  const response = await post(shield, '/api/pay', { total: 100 });
  assert.deepEqual(await response.json(), { paid: true });
  const [a, b] = of('POST /api/pay');
  assert.equal(a.body, b.body);
  assert.notEqual(a.headers['signature-input'], b.headers['signature-input']);
  assert.deepEqual(reviewed, [['checkout', 'checkout\n100.00']]);
  const done = JSON.parse(of('POST /api/sentomaru/step-up/complete')[0].body);
  assert.equal(done.id, STEP_ID);
  assert.deepEqual(Object.keys(done.presence).sort(), ['authenticatorData', 'clientDataJson', 'credentialId', 'nonce', 'operationId', 'signature']);
  assert.deepEqual(codes(), ['step-up-started', 'step-up-completed']);
}));

test('step-up: a challenge not bound to the operation or to the text is refused before the prompt', () => withAuthenticator({}, async soft => {
  const ids = [];
  for (const tamper of [c => ({ ...c, payload: 'checkout\n1.00' }), async () => issue({ operation: 'change_email', ids })]) {
    ids.length = 0;
    const { shield, of, events } = make(presenceRoutes(ids, { 'POST /api/sentomaru/step-up/challenge': async () => json(200, await tamper(await issue({ ids }))) }),
      [stepUp({ routes: [PAY], otherFactor: () => assert.fail('never a weaker way') })]);
    await shield.presence.register();
    const credentials = globalThis.navigator.credentials, get = credentials.get;
    credentials.get = () => assert.fail('the person was asked');
    assert.equal((await post(shield, '/api/pay', {})).status, 401);
    credentials.get = get;
    assert.equal(events.at(-1).reason, 'challenge-mismatch');
    assert.equal(of('POST /api/pay').length, 1);
  }
}));

test('step-up: cancelling ends it; the other factor is asked only without a passkey; nothing is offered without an id', async () => {
  const otherFactor = async () => { asked++; return true; };
  let asked = 0;
  await withAuthenticator({ refuse: 'NotAllowedError' }, async () => {
    const { shield, codes, of } = make(presenceRoutes(['AAAA']), [stepUp({ routes: [PAY], otherFactor })]);
    assert.equal((await post(shield, '/api/pay', {})).status, 401);
    assert.deepEqual([asked, codes().at(-1), of('POST /api/pay').length], [0, 'step-up-cancelled', 1]);
  });
  await withAuthenticator({}, async () => {
    const refused = make(presenceRoutes(['AAAA']), [stepUp({ routes: [PAY], otherFactor, review: () => false })]);
    assert.equal((await post(refused.shield, '/api/pay', {})).status, 401);
    assert.deepEqual([asked, refused.codes().at(-1)], [0, 'step-up-cancelled']);
    const without = make(presenceRoutes([]), [stepUp({ routes: [PAY], otherFactor })]);
    assert.equal((await post(without.shield, '/api/pay', {})).status, 200);
    assert.equal(asked, 1);
    const none = make(presenceRoutes([]), [stepUp({ routes: [PAY] })]);
    assert.equal((await post(none.shield, '/api/pay', {})).status, 401);
    assert.equal(none.codes().at(-1), 'passkey-missing');
    assert.equal(none.of('POST /api/sentomaru/presence/registration').length, 0, 'never registers by itself');
  });
  const old = make({ 'POST /api/pay': () => json(401, { code: 'challenge-required', challengeKind: 'step_up' }) }, [stepUp({ routes: [PAY] })]);
  assert.equal((await post(old.shield, '/api/pay', {})).status, 401);
  assert.deepEqual(old.codes(), ['step-up-unavailable']);
});

test('presence: approve gives the presence member and the text the server wrote', () => withAuthenticator({}, async () => {
  const ids = [];
  const { shield } = make(presenceRoutes(ids), [stepUp({ routes: [] })]);
  await shield.presence.register();
  const { presence, text } = await shield.presence.approve({ operation: 'checkout', input: { total: 7 } });
  assert.equal(text, 'checkout\n7');
  assert.equal(presence.operationId, 'op-1');
}));

// ------------------------------------------------------------------------------------------------------------------------------ hint, guard, configuration

const REGISTRATION = 'POST /api/sentomaru/presence/registration', CREDENTIALS = 'POST /api/sentomaru/presence/credentials';
const ISSUED = { registrationId: 'r-1', challenge: 'A'.repeat(43), rpId: 'shop.example.test', rpName: 'Shop', userHandle: 'AQIDBA', userName: 'account', excludeCredentialIds: [] };
const heldFor = operation => ({ ...HELD, operation });

test('passkey: both calls of the registration carry the proof of the session key, with the id of the registration', () => withAuthenticator({}, async () => {
  const { shield, of } = make(presenceRoutes([]), [signing({ routes: [PAY], store: memoryStore() }), stepUp()]);
  await shield.presence.register();
  await shield.presence.register({ replace: true });
  const { publicKey } = JSON.parse(of('POST /api/sentomaru/session/key')[0].body);
  const calls = [...of(REGISTRATION), ...of(CREDENTIALS)];
  assert.equal(calls.length, 4);
  for (const call of calls) assert.ok(await verifies(call, publicKey), call.key);
  assert.equal(new Set(calls.map(c => c.headers['signature-input'])).size, 4, 'a nonce for each');
  const bodies = of(REGISTRATION).map(c => JSON.parse(c.body));
  assert.deepEqual(bodies.map(b => [Object.keys(b), b.replace]), [[['replace', 'attempt'], false], [['replace', 'attempt'], true]]);
  assert.match(bodies[0].attempt, /^[A-Za-z0-9_-]{22}$/);
  assert.notEqual(bodies[0].attempt, bodies[1].attempt);
  assert.deepEqual(of(CREDENTIALS).map(c => { const b = JSON.parse(c.body); return [b.registrationId, b.replace]; }), [['r-1', false], ['r-1', true]]);
}));

test('passkey: a proof that cannot be made holds the registration, and nothing goes without it in silence', () => withAuthenticator({}, async () => {
  const broken = { 'POST /api/sentomaru/session/nonce': () => json(503, { code: 'unavailable' }) };
  const held = make(presenceRoutes([], broken), [signing({ routes: [PAY], store: memoryStore() }), stepUp()]);
  await assert.rejects(held.shield.presence.register(), SentomaruSigningError);
  assert.equal(held.of(REGISTRATION).length, 0);
  assert.deepEqual(held.events.map(e => [e.code, e.route, e.reason]), [['signing-failed', REGISTRATION, 'unavailable']]);
  const open = make(presenceRoutes([], { ...broken, [REGISTRATION]: () => json(403, { code: 'passkey-proof-required' }) }), [signing({ routes: [PAY], store: memoryStore(), failClosed: false }), stepUp()]);
  await assert.rejects(open.shield.presence.register(), { code: 'passkey-proof-required', status: 403 });
  assert.deepEqual(open.codes(), ['sent-unsigned']);
}));

test('passkey: an account that has one approves the new one with it, once, by the same body; the other factor is never asked', () => withAuthenticator({}, async () => {
  for (const replace of [false, true]) {
    const ids = [], shown = [];
    const operation = replace ? 'passkey_replace' : 'passkey_add';
    let has = false;
    const { shield, of } = make(presenceRoutes(ids, {
      [REGISTRATION]: (r, n) => (has && n === 2 ? json(401, heldFor(operation)) : json(200, ISSUED)),
      'POST /api/sentomaru/step-up/challenge': async () => json(200, await issue({ operation, payload: 'Nova passkey', ids })),
    }), [signing({ routes: [PAY], store: memoryStore() }), stepUp({ review: r => { shown.push([r.operation, r.text]); return true; }, otherFactor: () => assert.fail('other factor') })]);
    await shield.presence.register();
    has = true;
    await shield.presence.register({ replace });
    const [, first, second] = of(REGISTRATION);
    assert.equal(first.body, second.body);
    assert.notEqual(first.headers.signature, second.headers.signature);
    assert.deepEqual(shown, [[operation, 'Nova passkey']]);
    assert.equal(of('POST /api/sentomaru/step-up/complete').length, 1);
  }
}));

test('passkey: what stops the approval stops the registration, before any passkey is created', () => withAuthenticator({}, async () => {
  const cases = [
    [{ [REGISTRATION]: () => json(401, heldFor('passkey_add')), 'POST /api/sentomaru/step-up/challenge': async () => json(200, await issue({ operation: 'passkey_add', ids: [] })) }, 'passkey-missing'],
    [{ [REGISTRATION]: () => json(401, heldFor('passkey_add')), 'POST /api/sentomaru/step-up/challenge': async () => json(200, await issue({ operation: 'checkout', ids: ['AAAA'] })) }, 'challenge-mismatch'],
    [{ [REGISTRATION]: () => json(401, { ...HELD, stepUp: undefined }) }, 'step-up-unavailable'],
    [{ [REGISTRATION]: () => json(403, { code: 'passkey-login-required' }) }, 'passkey-login-required'],
    [{ [REGISTRATION]: () => json(200, { ...ISSUED, registrationId: undefined }) }, 'malformed-response'],
  ];
  for (const [routes, code] of cases) {
    const { shield, of } = make(presenceRoutes([], routes), [stepUp({ routes: [], otherFactor: () => assert.fail('other factor') })]);
    await assert.rejects(shield.presence.register(), e => e.code === code, code);
    assert.equal(of(CREDENTIALS).length, 0);
    assert.equal(of(REGISTRATION).length, 1, code);
  }
  const ids = [];
  const again = make(presenceRoutes(ids, { [REGISTRATION]: (r, n) => (n === 1 ? json(200, ISSUED) : json(401, heldFor('passkey_add'))),
    'POST /api/sentomaru/step-up/challenge': async () => json(200, await issue({ operation: 'passkey_add', ids })) }), [stepUp({ routes: [] })]);
  await again.shield.presence.register();
  await assert.rejects(again.shield.presence.register(), { code: 'step-up-refused' });
  assert.equal(again.of(REGISTRATION).length, 3, 'one approval, one repetition');
}));

test('passkey: the reauthentication is asked once, only when the backend asks, and its value is in one body and nowhere else', () => withAuthenticator({}, async () => {
  const lines = [], saved = console.warn;
  console.warn = (...a) => lines.push(a.join(' '));
  try {
    const wanted = r => r.json().then(b => (b.reauth === SECRET ? json(200, ISSUED) : json(403, { code: b.reauth === undefined ? 'passkey-reauth-required' : 'passkey-reauth-refused' })));
    let asked = 0;
    const run = (reauthenticate, answer = wanted) => {
      const made = make(presenceRoutes([], { [REGISTRATION]: answer }), [stepUp({ routes: [], reauthenticate })]);
      return { ...made, done: made.shield.presence.register().then(r => r.outcome, e => { lines.push(e.message, e.stack, String(e.cause), JSON.stringify(e)); return e.code; }) };
    };
    const good = run(async () => { asked++; return SECRET; });
    assert.equal(await good.done, 'registered');
    assert.equal(good.seen.filter(s => s.body.includes(SECRET)).length, 1);
    assert.ok(!good.seen.some(s => s.url.includes(encodeURIComponent(SECRET)) || JSON.stringify(s.headers).includes(SECRET)));
    lines.push(JSON.stringify(good.events));
    const calm = run(async () => assert.fail('not asked for'), () => json(200, ISSUED));
    assert.equal(await calm.done, 'registered');
    assert.equal(asked, 1);
    assert.equal(await run(undefined).done, 'passkey-reauth-required');
    assert.equal(await run(async () => null).done, 'aborted');
    assert.equal(await run(async () => 'x'.repeat(1025)).done, 'passkey-reauth-failed');
    assert.equal(await run(async () => { throw new Error(SECRET); }).done, 'passkey-reauth-failed');
    const wrong = run(async () => `${SECRET}!`);
    assert.equal(await wrong.done, 'passkey-reauth-refused');
    assert.equal(wrong.of(REGISTRATION).length, 2, 'never asked twice');
    const deaf = run(async () => SECRET, () => json(403, { code: 'passkey-reauth-required' }));
    assert.equal(await deaf.done, 'passkey-reauth-required');
    assert.equal(deaf.of(REGISTRATION).length, 2, 'never asked twice, even when the backend insists');
    const off = run(async () => SECRET, () => json(403, { code: 'passkey-reauth-unavailable' }));
    assert.equal(await off.done, 'passkey-reauth-unavailable');
    assert.ok(!lines.join('\n').includes(SECRET));
  } finally { console.warn = saved; }
}));

test('automation hint: only to the API origin, and the request goes on without waiting', async () => {
  const { shield, seen } = make({ 'GET /api/x': () => json(200, {}) }, [automationHint()]);
  await shield.fetch(`${API}/api/x`);
  await shield.fetch('https://other.example.test/api/x');
  assert.deepEqual(seen.map(s => s.headers['sentomaru-client-automation']), ['0', undefined]);
});

test('dom guard: the report has kind, tag and origin only, within 50 rows and 4 KiB', async () => {
  const { shield, of, events } = make({ 'POST /api/sentomaru/dom-guard': () => json(204) }, [domGuard({ delayMs: 5 })]);
  const target = globalThis.fetch;
  for (let i = 0; i < 120; i++) await globalThis.fetch(`data:,${i}`).catch(() => {});
  const xs = Array.from({ length: 120 }, (_, i) => `https://evil-${i}.example.test/steal?card=${SECRET.replaceAll(' ', '')}`);
  for (const x of xs) void globalThis.fetch(x, { signal: AbortSignal.abort() }).catch(() => {});
  await new Promise(r => setTimeout(r, 120));
  shield.stop();
  assert.notEqual(globalThis.fetch, target, 'stop() gives the page its fetch back');
  const reports = of('POST /api/sentomaru/dom-guard');
  const rows = reports.flatMap(r => { assert.ok(r.body.length <= 4096); const b = JSON.parse(r.body); assert.deepEqual(Object.keys(b), ['schema', 'violations']); assert.ok(b.violations.length <= 50); return b.violations; });
  assert.equal(rows.length, 120);
  for (const row of rows) { assert.deepEqual(Object.keys(row), ['kind', 'tag', 'origin']); assert.match(row.origin, /^https:\/\/evil-\d+\.example\.test$/); }
  assert.equal(events.length, 0);
});

test('dom guard: what names no origin stays out of the report', async () => {
  const node = (tagName, attributes) => ({ tagName, getAttribute: name => attributes[name] ?? null });
  const nodes = [node('SCRIPT', {}), node('IFRAME', { srcdoc: '<p>' }), node('SCRIPT', { src: 'https://' }), node('SCRIPT', { src: 'https://cdn.example.test/a.js?u=ana' })];
  globalThis.document = { documentElement: { querySelectorAll: () => nodes } };
  try {
    const { shield, of } = make({ 'POST /api/sentomaru/dom-guard': () => json(204) }, [domGuard({ delayMs: 5, allowInlineScripts: false, watchNetwork: false })]);
    await new Promise(r => setTimeout(r, 40));
    shield.stop();
    assert.deepEqual(of('POST /api/sentomaru/dom-guard').map(r => JSON.parse(r.body).violations), [[{ kind: 'unauthorized_script_origin', tag: 'SCRIPT', origin: 'https://cdn.example.test' }]]);
  } finally { delete globalThis.document; }
});

test('configuration: a mistake throws when the shield is created, names the option and never quotes the value', () => {
  const ok = { apiOrigin: API, fetchImpl: async () => json(200, {}) };
  const signed = routes => ({ ...ok, use: [signing({ routes, store: memoryStore() })] });
  const wrong = {
    ...Object.fromEntries(['localhost:5000', 'SECRETVALUE.example.test', '', 'javascript:alert(1)', 'https://api.example.test/v1', 'https://u:p@api.example.test', null, 'null', 'file:///x'].map(v => [`apiOrigin ${v}`, [{ ...ok, apiOrigin: v }, 'apiOrigin']])),
    'no page and no apiOrigin': [{ use: [] }, 'apiOrigin'],
    basePath: [{ ...ok, basePath: '/api/sentomaru/' }, 'basePath'],
    headers: [{ ...ok, headers: { Authorization: 'SECRETVALUE' } }, 'headers'],
    onEvent: [{ ...ok, onEvent: 'x' }, 'onEvent'],
    fetchImpl: [{ ...ok, fetchImpl: 'x' }, 'fetchImpl'],
    use: [{ ...ok, use: signing }, 'use'],
    'not called': [{ ...ok, use: [signing] }, 'use'],
    hole: [{ ...ok, use: [undefined] }, 'use'],
    'no routes': [{ ...ok, use: [signing()] }, 'signing'],
    'empty routes': [signed([]), 'signing'],
    ...Object.fromEntries([null, {}, { path: '/api/pay' }, { method: ' POST', path: '/api/pay' }, ...['api/pay', `${API}/api/pay`, '/api/pay?x=1', '/api/pay#a', '/api/*/pay', '//api/pay', '/x/../api/pay', '/preço', '/a b', 7].map(path => ({ method: 'POST', path }))]
      .map(rule => [`route ${JSON.stringify(rule)}`, [signed([PAY, rule]), 'signing: route 2']])),
    external: [{ ...ok, use: [loginChallenge({ routes: [LOGIN], external: { turnstile: 'x' } })] }, 'loginChallenge'],
    review: [{ ...ok, use: [stepUp({ routes: [PAY], review: true })] }, 'stepUp: review'],
    'step-up with no route at all': [{ ...ok, use: [stepUp()] }, 'stepUp: without signing'],
  };
  for (const [name, [options, says]] of Object.entries(wrong)) {
    assert.throws(() => createSentomaruShield(options), e => e.name === 'SentomaruShieldError' && e.code === 'config-invalid' && e.message.includes(`config-invalid: ${says}`) && !e.message.includes('SECRETVALUE'), name);
  }
  const { shield } = make({}, []);
  assert.throws(() => shield.angular(undefined), { code: 'config-invalid' });
  assert.throws(() => shield.axios({}), { code: 'config-invalid' });
  for (const path of ['/', '/api/*', '/*', '/api/%70ay', '/pre%C3%A7o', '/a-b_c~d.e/1:2']) createSentomaruShield(signed([{ method: '*', path }]));
  createSentomaruShield({ ...ok, apiOrigin: `${API}/` });
});

test('messages: every event has a text in the three languages', () => {
  const source = readFileSync(new URL('./sentomaru-web-shield.mjs', import.meta.url), 'utf8');
  const emitted = new Set([...source.matchAll(/emit\(([^{]*)\{/g)].flatMap(m => [...m[1].split(' ? ').at(-1).matchAll(/'([a-z-]+)'/g)].map(q => q[1])));
  assert.ok(emitted.size >= 15, String(emitted.size));
  for (const table of [messages.ptBR, messages.en, messages.es]) assert.deepEqual(Object.keys(table).sort(), [...emitted].sort());
});

const redirected = response => Object.defineProperty(response, 'redirected', { value: true });

test('redirect: a protected request does not follow it, in the three transports, and a challenge from elsewhere is not answered', async () => {
  const use = () => [signing({ routes: [PAY], store: memoryStore() }), loginChallenge({ routes: [LOGIN] })];
  const refused = e => e.name === 'SentomaruShieldError' && e.code === 'redirect-refused';
  const challenge = { code: 'login-challenge-required', challenge: WORK };
  const seen = [];
  const f = make(sessionRoutes({ 'POST /api/login': r => { seen.push(r.redirect); return redirected(json(403, challenge)); }, 'POST /api/pay': r => { seen.push(r.redirect); return redirected(json(200, {})); }, 'POST /free': r => { seen.push(r.redirect); return json(200, {}); } }), use());
  await assert.rejects(post(f.shield, '/api/login', {}), refused);
  await assert.rejects(post(f.shield, '/api/pay', {}), refused);
  assert.equal(f.of('POST /api/login').length, 1);
  assert.deepEqual(f.codes(), ['redirect-refused', 'redirect-refused']);
  await post(f.shield, '/free', {});
  await post(f.shield, '/api/pay', {}, { redirect: 'error' }).catch(() => {});
  assert.deepEqual(seen, ['manual', 'manual', 'follow', 'error'], 'what the page asked for stays');

  const { shield, codes } = make(sessionRoutes(), use());
  const elsewhere = 'https://other.example.test/api/login';
  const sent = [];
  // The fetch backend says `redirected` or `opaqueredirect`; the XHR one has only the final address.
  for (const a of [{ status: 200, type: 4, url: elsewhere }, { status: 403, error: challenge, url: elsewhere }, { status: 403, error: challenge, redirected: true }, { status: 0, responseType: 'opaqueredirect', redirected: false }]) {
    const next = req => new Observable(s => { sent.push(req); if (a.status === 200) { s.next(a); s.complete(); } else s.error(a); });
    await assert.rejects(collect(shield.angular(Observable)(angularRequest('POST', `${API}/api/login`, {}), next)), refused, JSON.stringify(a));
  }
  assert.equal(sent.length, 4);
  const same = await collect(shield.angular(Observable)(angularRequest('POST', `${API}/api/login#x`, {}), () => new Observable(s => { s.next({ status: 200, type: 4, url: `${API}/api/login` }); s.complete(); })));
  assert.equal(same.values.length, 1);

  for (const status of [200, 403]) {
    const response = { status, data: JSON.stringify(challenge), headers: {}, request: { responseURL: elsewhere } };
    const instance = { defaults: { adapter: async () => { if (status === 200) return response; throw Object.assign(new Error('x'), { response }); } }, getUri: c => c.url };
    shield.axios(instance);
    await assert.rejects(instance.defaults.adapter({ method: 'post', url: `${API}/api/login`, data: '{}', headers: {} }), refused);
  }
  // The fetch adapter: a redirect that was not followed is a success with status 0.
  const options = [];
  for (const fetchOptions of [undefined, { redirect: 'follow', priority: 'high' }]) {
    const instance = { defaults: { adapter: async c => { options.push(c.fetchOptions); return { status: 0, data: '', headers: {} }; } }, getUri: c => c.url };
    shield.axios(instance);
    await assert.rejects(instance.defaults.adapter({ method: 'post', url: `${API}/api/login`, data: '{}', headers: {}, fetchOptions }), refused);
  }
  assert.deepEqual(options, [{ redirect: 'manual' }, { redirect: 'manual', priority: 'high' }]);
  assert.ok(codes().every(c => c === 'redirect-refused'));
});

test('angular: a lost connection stays a lost connection, also with params; a redirect with params is still refused', async () => {
  const { shield, codes } = make(sessionRoutes(), [loginChallenge({ routes: [LOGIN] })]);
  const request = () => Object.assign(angularRequest('POST', `${API}/api/login`, {}), { urlWithParams: `${API}/api/login?a=1` });
  const answer = error => collect(shield.angular(Observable)(request(), () => new Observable(s => s.error(error))));
  // HttpXhrBackend: without an answer, `url` is the address of the request without its params.
  const lost = { status: 0, url: `${API}/api/login`, error: {} };
  await assert.rejects(answer(lost), e => e === lost);
  assert.deepEqual(codes(), []);
  await assert.rejects(answer({ status: 403, url: `${API}/other?a=1`, error: null }), { code: 'redirect-refused' });
  await assert.rejects(answer({ status: 0, responseType: 'opaqueredirect', url: `${API}/api/login?a=1` }), { code: 'redirect-refused' });
});

test('an answer that no protection waits for reaches the page before its body ends', async () => {
  const open = type => new Response(new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode('part')); } }), { status: 403, headers: { 'Content-Type': type } });
  const { shield } = make(sessionRoutes({ 'POST /api/login': () => open('text/html'), 'POST /api/pay': () => open('application/json') }), [signing({ routes: [PAY], store: memoryStore() }), loginChallenge({ routes: [LOGIN] })]);
  for (const path of ['/api/login', '/api/pay']) {
    const response = await Promise.race([post(shield, path, {}), new Promise(r => setTimeout(r, 500, null))]);
    assert.equal(response?.status, 403, path);
  }
});

test('angular: the challenge is read whatever the response type the page asked for', async () => {
  const bytes = new TextEncoder().encode(JSON.stringify({ code: 'login-challenge-required', challenge: WORK }));
  for (const error of [new Blob([bytes]), bytes.buffer]) {
    const { shield } = make({}, [loginChallenge({ routes: [LOGIN] })]);
    const answers = [{ status: 403, error }, { status: 200, type: 4 }];
    const { values } = await collect(shield.angular(Observable)(angularRequest('POST', `${API}/api/login`, {}), () => new Observable(s => { const a = answers.shift(); if (a.status === 200) { s.next(a); s.complete(); } else s.error(a); })));
    assert.equal(values.at(-1).status, 200);
  }
});

test('step-up: a route without a summary on the server is told to the page, and neither the passkey nor the other factor is asked', async () => {
  let asked = 0;
  const { shield, events, seen } = make(sessionRoutes({
    'POST /api/pay': () => json(401, { code: 'challenge-required', challengeKind: 'step_up', operation: 'checkout', stepUp: { id: 'a'.repeat(64), expiresInSeconds: 300 } }),
    'POST /api/sentomaru/step-up/challenge': () => json(409, { code: 'step-up-summary-missing' }),
  }), [signing({ routes: [PAY], store: memoryStore() }), stepUp({ review: () => { asked++; return true; }, otherFactor: async () => { asked++; return true; } })]);
  assert.equal((await post(shield, '/api/pay', {})).status, 401);
  assert.equal(asked, 0);
  assert.deepEqual(events.map(e => [e.code, e.reason]), [['step-up-started', undefined], ['step-up-unavailable', 'step-up-summary-missing']]);
  assert.equal(seen.filter(s => s.key === 'POST /api/pay').length, 1);
});

test('session.end cleans only the page: no call to the backend, a new registration on the next request, and another key with forgetKey', async () => {
  const { shield, seen, of } = make(sessionRoutes({ 'POST /api/pay': () => json(200, {}) }), [signing({ store: memoryStore(), routes: [PAY] })]);
  const keys = () => of('POST /api/sentomaru/session/key').map(e => JSON.parse(e.body).keyId);
  await post(shield, '/api/pay', {});
  const before = seen.length;
  await shield.session.end();
  assert.equal(seen.length, before);
  await post(shield, '/api/pay', {});
  await shield.session.end({ forgetKey: true });
  await post(shield, '/api/pay', {});
  const [first, second, third] = keys();
  assert.equal(second, first);
  assert.notEqual(third, first);
  assert.ok(seen.every(e => !e.key.startsWith('DELETE')));
});

test('a RegExp route with the g flag matches every time', async () => {
  const { shield, of } = make(sessionRoutes({ 'POST /api/documents/1/sign': () => json(200, {}) }), [signing({ store: memoryStore(), routes: [{ method: 'POST', path: /^\/api\/documents\/[^/]+\/sign$/g }] })]);
  for (let i = 0; i < 3; i++) await post(shield, '/api/documents/1/sign', {});
  assert.ok(of('POST /api/documents/1/sign').every(e => e.headers.signature));
});

// ------------------------------------------------------------------------------------------------------------------------------------------- angular, axios

function angularRequest(method, url, body, headers = {}) {
  return { method, url, urlWithParams: url, body, headers, serializeBody() { return this.body == null || typeof this.body === 'string' || this.body instanceof ArrayBuffer || this.body instanceof FormData ? this.body : JSON.stringify(this.body); },
    clone(u) { return angularRequest(method, url, 'body' in u ? u.body : this.body, { ...this.headers, ...u.setHeaders }); } };
}
function collect(observable) {
  return new Promise((resolve, reject) => { const values = []; observable.subscribe({ next: v => values.push(v), error: reject, complete: () => resolve({ values }) }); });
}

test('angular: signs what HttpClient sends, repeats a challenge once, passes errors on, and cancels on unsubscribe', async () => {
  const { shield, of } = make(sessionRoutes(), [automationHint(), signing({ routes: [PAY], store: memoryStore() }), loginChallenge({ routes: [LOGIN] })]);
  const interceptor = shield.angular(Observable);
  const sent = [];
  const next = answers => req => new Observable(s => { sent.push(req); const a = answers.shift(); if (a.status === 200) { s.next({ type: 0 }); s.next(a); s.complete(); } else s.error(a); });

  await collect(interceptor(angularRequest('POST', `${API}/api/pay`, { a: 1 }), next([{ status: 200 }])));
  const { publicKey } = JSON.parse(of('POST /api/sentomaru/session/key')[0].body);
  assert.ok(await verifies({ url: `${API}/api/pay`, body: sent[0].serializeBody(), headers: Object.fromEntries(Object.entries(sent[0].headers).map(([k, v]) => [k.toLowerCase(), v])) }, publicKey));

  const form = new FormData();
  form.append('a', '1');
  await collect(interceptor(angularRequest('POST', `${API}/api/pay`, form), next([{ status: 200 }])));
  assert.ok(sent[1].body instanceof ArrayBuffer);
  assert.match(sent[1].headers['Content-Type'], /^multipart\/form-data; boundary=/);

  const { values } = await collect(interceptor(angularRequest('POST', `${API}/api/login`, {}), next([{ status: 403, error: { code: 'login-challenge-required', challenge: WORK } }, { status: 200 }])));
  assert.equal(values.at(-1).status, 200);
  assert.equal(sent.at(-1).headers['X-Sentomaru-Login-Challenge'], vectors.browser.work[0].header);
  const failure = { status: 500, error: null };
  await assert.rejects(collect(interceptor(angularRequest('POST', `${API}/api/pay`, {}), next([failure]))), e => e === failure);

  const plain = angularRequest('GET', 'https://other.example.test/x');
  assert.equal(interceptor(plain, r => r), plain, 'another origin is untouched, and synchronous');

  const before = sent.length;
  const subscription = interceptor(angularRequest('POST', `${API}/api/login`, {}), next([{ status: 403, error: { code: 'login-challenge-required', challenge: { ...WORK, work: { bits: 20 } } } }]))
    .subscribe({ next() { assert.fail(); }, error() { assert.fail(); }, complete() { assert.fail(); } });
  await new Promise(r => setTimeout(r, 20));
  subscription.unsubscribe();
  await new Promise(r => setTimeout(r, 50));
  assert.equal(sent.length, before + 1);
});

test('axios (an object of the same shape, NOT the library): the adapter signs the transformed data, repeats once and keeps the error of axios', async () => {
  const { shield, of } = make(sessionRoutes(), [signing({ routes: [PAY], store: memoryStore() }), loginChallenge({ routes: [LOGIN] })]);
  const sent = [];
  let answers = [];
  const base = async config => { sent.push(config); const response = answers.shift(); if (response.status < 300) return response; throw Object.assign(new Error(`status ${response.status}`), { response }); };
  const instance = { defaults: { adapter: ['xhr', 'fetch'] }, getUri: c => c.baseURL + c.url };
  shield.axios(instance, names => { assert.deepEqual(names, ['xhr', 'fetch']); return base; });
  const send = (url, data) => instance.defaults.adapter({ method: 'post', baseURL: API, url, data, headers: { toJSON: () => ({ 'Content-Type': 'application/json' }) } });

  answers = [{ status: 200, data: '{}' }];
  await send('/api/pay', '{"a":1}');
  const { publicKey } = JSON.parse(of('POST /api/sentomaru/session/key')[0].body);
  assert.ok(await verifies({ url: `${API}/api/pay`, body: sent[0].data, headers: Object.fromEntries(Object.entries(sent[0].headers).map(([k, v]) => [k.toLowerCase(), v])) }, publicKey));
  answers = [{ status: 403, data: JSON.stringify({ code: 'login-challenge-required', challenge: WORK }), headers: {} }, { status: 200, data: '{}' }];
  assert.equal((await send('/api/login', '{}')).status, 200);
  assert.equal(sent.at(-1).headers['X-Sentomaru-Login-Challenge'], vectors.browser.work[0].header);
  answers = [{ status: 401, data: '{"code":"login-refused"}', headers: {} }];
  await assert.rejects(send('/api/login', '{}'), { message: 'status 401' });
});

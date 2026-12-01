// O que o laboratorio do Cordova prova SEM aparelho: o nucleo (o mesmo arquivo do Capacitor) sobre a fachada REAL do Cordova
// (www/bridge.js) com `exec` falso; os adaptadores; a recusa de prod; o log sem segredo. Nao prova o plugin nativo, o aparelho nem o servidor.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { createSentomaru, fromExec } = require('../../www/bridge.js');
const { signalsHeader } = require('../../www/signals.js');
const core = require('../www/js/lab-core.js');
const adapters = require('../www/js/lab-adapters.js');

const CONFIG = JSON.parse(fs.readFileSync(path.join(__dirname, '../lab-config.example.json'), 'utf8'));
const SECRET = 'sess-0123456789abcdef0123456789abcdef';
const SIGNATURE = 'sig1=:MEUCIQDabcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJ=:';

// `exec` do Cordova: exec(success, failure, service, action, args). Aqui cada chamada vira { method, args } e responde {value}.
function fakeExec(state = 'Enrolled') {
  const calls = [];
  const exec = (ok, fail, service, action, [method, args]) => {
    assert.equal(service, 'Sentomaru'); assert.equal(action, 'call');
    calls.push({ method, args });
    const value = {
      state: () => state,
      enroll: () => { state = 'Enrolled'; return { installationId: 'i', sessionId: SECRET }; },
      reset: () => { state = 'NotEnrolled'; return null; },
      reattestationDue: () => false,
      reattest: () => ({ outcome: 'completed', result: {} }),
      collectSignals: () => [{}, {}],
      collectSignalsSnapshot: () => ({ collectedAt: '2026-11-18T12:00:00Z', durationMs: 5, observations: [{ capabilityId: 'root_indicated', version: '1.0.0', state: 'not_detected', source: 'device', observedAt: '2026-11-18T12:00:00Z', data: { k: 'v' } }] }),
      reattestIfDue: () => ({ outcome: 'notNow', reason: 'not_due', retryAfterMs: 1 }),
      sealedConfigure: () => null,
      sealedLoad: () => 'AQID',
      sealedString: () => 'abc',
      sessionId: () => SECRET,
      renewSession: () => SECRET,
      sign: () => ({ signature: SIGNATURE, 'signature-input': 'sig1=("@method")', 'content-digest': 'sha-256=:AAAA:' }),
    }[method];
    queueMicrotask(() => ok({ value: value ? value() : null }));
  };
  return { exec, calls };
}

function fakeHttp(status = () => 200) {
  const posts = [];
  return {
    posts,
    http: {
      async post(url, headers, body) {
        posts.push({ url, headers, body });
        if (url === CONFIG.challengeUrl) return { status: 201, text: JSON.stringify({ challengeId: 'c1', challenge: 'TOKEN_DO_DESAFIO_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', attestationChallenge: 'QVRURVNUQVRJT05fQ0hBTExFTkdFX0JBU0U2NF9WQUxVRQ==', expiresAt: '2026-11-18T13:00:00Z' }) };
        return { status: status(), text: '{"code":"proof-required"}' };
      },
    },
  };
}

// o plugin real (www/sentomaru.js) expoe signalsHeader; aqui a mesma ligacao sobre o facade de teste
function withSignals(sdk) { return Object.assign({}, sdk, { signalsHeader: (o) => signalsHeader(sdk, o) }); }

function make(opts = {}) {
  const { exec, calls } = fakeExec(opts.state);
  const { http, posts } = fakeHttp();
  const lines = [];
  const lab = core.createLab({ sdk: withSignals(createSentomaru(fromExec(exec))), http, config: 'config' in opts ? opts.config : CONFIG, framework: 'cordova', sink: (l) => lines.push(l) });
  return { lab, calls, posts, lines };
}

test('o nucleo, a interface e o logo do Cordova sao identicos aos do Capacitor (fonte unica)', () => {
  const cap = path.join(__dirname, '../../../capacitor/example/public');
  for (const [mine, theirs] of [['www/js/lab-core.js', 'lab-core.js'], ['www/js/lab-ui.js', 'lab-ui.js'], ['www/img/sentomaru-logo.png', 'sentomaru-logo.png']]) {
    assert.ok(fs.readFileSync(path.join(__dirname, '..', mine)).equals(fs.readFileSync(path.join(cap, theirs))), mine);
  }
  assert.ok(fs.readFileSync(path.join(__dirname, '../lab-config.example.json')).equals(fs.readFileSync(path.join(__dirname, '../../../capacitor/example/lab-config.example.json'))));
});

test('pela fachada real: enroll leva o desafio como objeto e sign leva o corpo em Base64 e os sinais em optional', async () => {
  const t = make({ state: 'NotEnrolled' });
  await t.lab.press('policy');
  const enroll = t.calls.find((c) => c.method === 'enroll');
  assert.deepEqual(Object.keys(enroll.args.challenge).sort(), ['attestationChallengeB64', 'expiresAtEpochMs', 'id', 'token']);
  const signs = t.calls.filter((c) => c.method === 'sign');
  assert.ok(signs.length > 20);
  for (const s of signs) assert.match(s.args.body, /^[A-Za-z0-9+/]+={0,2}$/);
  const withSignals = signs.filter((s) => s.args.optional && s.args.optional['x-sentomaru-signals']);
  assert.equal(withSignals.length, 4);
  const header = JSON.parse(withSignals[0].args.optional['x-sentomaru-signals']);
  assert.equal(header.observations[0].state, 'NOT_DETECTED');
  assert.deepEqual(header.observations[0].detail, { k: 'v' });
});

test('E01..E15 na ordem pela fachada real', async () => {
  const t = make();
  await t.lab.press('policy');
  const ids = t.lines.map((l) => /^SentomaruLab (E\d\d[ab]?) /.exec(l)?.[1]).filter(Boolean);
  assert.deepEqual(ids, ['E01', 'E02', 'E03', 'E04', 'E05', 'E06', 'E07', 'E08a', 'E08b', 'E09', 'E10', 'E11', 'E12', 'E13', 'E14', 'E15']);
});

test('botoes: cada um chama o que a tabela diz (fachada real do Cordova)', async () => {
  for (const g of core.GROUPS) {
    for (const b of g.buttons) {
      if (b.id === 'all' || b.id === 'policy') continue;
      const t = make();
      if (b.id === 'tamper' || b.id === 'replay') { await t.lab.press('signedOk'); t.calls.length = 0; }
      await t.lab.press(b.id);
      const got = t.calls.map((c) => c.method).filter((m, i, a) => m !== a[i - 1]);
      assert.deepEqual(got, b.calls.filter((m, i, a) => m !== a[i - 1]), `botao ${b.id}`);
    }
  }
});

test('prod e recusado antes de qualquer chamada nativa', async () => {
  for (const id of ['init', 'all', 'policy', 'enroll']) {
    const t = make({ config: { ...CONFIG, environment: 'prod' } });
    await t.lab.press(id);
    assert.deepEqual(t.calls, [], id);
    assert.equal(t.posts.length, 0, id);
    assert.ok(t.lines.some((l) => /ERRO ConfigurationError RECUSADO/.test(l)), id);
  }
});

test('a fumaca D22 usa o nome cordova e o script de aparelho a le', async () => {
  const t = make();
  await t.lab.press('smoke');
  const smoke = t.lines.filter((l) => l.startsWith('SentomaruSmoke: '));
  assert.equal(smoke.length, 6);
  assert.ok(smoke.every((l) => l.startsWith('SentomaruSmoke: SMOKE cordova ')));
  assert.equal(smoke.at(-1), 'SentomaruSmoke: SMOKE cordova DONE');
  const tmp = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'd22c-'));
  const file = path.join(tmp, 'logcat.txt');
  fs.writeFileSync(file, smoke.join('\n') + '\n');
  const out = require('node:child_process').execFileSync('bash', [path.join(__dirname, '../../../../ops/devices/a9-d22-hibridos.sh'), 'avaliar', 'cordova', file], { encoding: 'utf8' });
  assert.match(out, /D22 cordova PASS/);
});

test('o log nao contem sessionId, assinatura, desafio ou token', async () => {
  const t = make();
  await t.lab.press('all'); await t.lab.press('policy');
  const all = t.lines.join('\n');
  for (const v of [SECRET, SIGNATURE, SIGNATURE.slice(8, 40), 'TOKEN_DO_DESAFIO', 'QVRURVNUQVRJT05f']) assert.ok(!all.includes(v), v);
});

test('o argumento de lancamento escolhe o roteiro', () => {
  assert.equal(core.parseLaunchMode('sentomarulab://lab?mode=policy'), 'policy');
  assert.equal(core.parseLaunchMode('sentomarulab://lab?mode=auto'), 'auto');
  assert.equal(core.parseLaunchMode('sentomarulab://lab'), null);
});

test('adaptador HTTP: corpo cru (serializer utf8), erro HTTP e resultado, falha de rede e NetworkError', async () => {
  let sent;
  const plugin = { sendRequest: (url, o, ok) => { sent = { url, o }; ok({ status: 200, data: '{"a":1}' }); } };
  assert.deepEqual(await adapters.makeHttp(plugin).post('https://h.example/p', { 'Content-Type': 'application/json' }, '{"lab":"ok"}'), { status: 200, text: '{"a":1}' });
  assert.equal(sent.o.data, '{"lab":"ok"}'); assert.equal(sent.o.serializer, 'utf8'); assert.equal(sent.o.method, 'post');
  const httpError = { sendRequest: (u, o, ok, fail) => fail({ status: 401, error: '{"code":"x"}' }) };
  assert.deepEqual(await adapters.makeHttp(httpError).post('u', {}, '{}'), { status: 401, text: '{"code":"x"}' });
  const down = { sendRequest: (u, o, ok, fail) => fail({ status: -3, error: 'timeout' }) };
  await assert.rejects(adapters.makeHttp(down).post('u', {}, '{}'), (e) => e.code === 'NetworkError');
});

test('adaptador de arquivo escreve no fim de lab.log do diretorio de dados', async () => {
  const written = [];
  const writer = { length: 7, seek(n) { this.pos = n; }, write(blob) { written.push({ pos: this.pos, size: blob.size }); this.onwriteend(); } };
  const fsLike = {
    dataDirectory: 'file:///data/',
    resolveLocalFileSystemURL: (dir, ok) => { assert.equal(dir, 'file:///data/'); ok({ getFile: (name, o, ok2) => { assert.equal(name, 'lab.log'); assert.deepEqual(o, { create: true }); ok2({ createWriter: (cb) => cb(writer) }); } }); },
  };
  await adapters.makeFiles(fsLike).append('linha\n');
  assert.deepEqual(written, [{ pos: 7, size: 6 }]);
});

test('loadConfig devolve null sem arquivo; index.html carrega os scripts na ordem e o app e o unico br.com.ebees.sentomaru.lab', async () => {
  assert.equal(await adapters.loadConfig(async () => ({ ok: false })), null);
  assert.equal(await adapters.loadConfig(async () => { throw new Error('x'); }), null);
  const html = fs.readFileSync(path.join(__dirname, '../www/index.html'), 'utf8');
  const order = [...html.matchAll(/<script src="([^"]+)"/g)].map((m) => m[1]);
  assert.deepEqual(order, ['cordova.js', 'js/lab-core.js', 'js/lab-ui.js', 'js/lab-adapters.js', 'js/rasp-probe.js', 'js/index.js']);
  const xml = fs.readFileSync(path.join(__dirname, '../config.xml'), 'utf8');
  assert.match(xml, /<widget id="br\.com\.ebees\.sentomaru\.lab"/);
  assert.match(xml, /name="URL_SCHEME" value="sentomarulab"/);
  assert.match(fs.readFileSync(path.join(__dirname, '../.gitignore'), 'utf8'), /^lab-config\.json$/m);
});

test('utilitarios pelo facade real do Cordova (exec falso): sealed* e reattestIfDue, sem conteudo no log', async () => {
  const { lab, calls, lines } = make();
  for (const id of ['sealedConfig', 'sealedLoad', 'sealedStr', 'reattestIfDue']) await lab.press(id);
  assert.deepEqual(calls.map((c) => c.method), ['sealedConfigure', 'sealedLoad', 'sealedString', 'reattestIfDue']);
  assert.deepEqual(calls[1].args, { key: 'lab_sealed' });
  assert.match(lines.join('\n'), /3 bytes/);
  assert.match(lines.join('\n'), /resultado notNow \(not_due\)/);
});

test('sonda do RASP (D-05d-6): URL do modo, uma linha JSON por fase, arquivo go-second', async () => {
  const probe = require('../www/js/rasp-probe.js');
  assert.equal(probe.isRaspProbeUrl('sentomarulab://lab?mode=rasp'), true);
  assert.equal(probe.isRaspProbeUrl('sentomarulab://lab?mode=policy'), false);
  assert.equal(probe.isRaspProbeUrl(''), false);
  const obs = (id, state, data) => ({ capabilityId: id, state, data });
  const sdk = { calls: 0, async collectSignalsSnapshot(o) { assert.deepEqual(o, { rasp: true }); this.calls++; return { observations: [obs('app_debuggable', 'notDetected', { indicators: 'none' }), obs('outra', 'detected', {})] }; } };
  const lines = [];
  const realSetTimeout = global.setTimeout;
  global.setTimeout = (fn) => realSetTimeout(fn, 0); // sem as pausas de 400 ms
  try { await probe.run(sdk, async () => false, (l) => lines.push(l)); } finally { global.setTimeout = realSetTimeout; }
  assert.equal(sdk.calls, probe.WARMUP + probe.ROUNDS); // sem go-second, so a fase first
  assert.equal(lines.length, 1);
  const first = JSON.parse(lines[0]);
  assert.deepEqual([first.phase, first.rounds], ['first', 20]);
  assert.deepEqual(first.states.app_debuggable, { NOT_DETECTED: 20 });
  assert.deepEqual(first.details.app_debuggable, { 'indicators=none': 20 });
  assert.equal('outra' in first.states, false);
});

test('sonda do RASP (D-05d-11): com go-second e go-warm a fase second aquece antes de medir; sem go-warm, nao', async () => {
  const probe = require('../www/js/rasp-probe.js');
  const run = async (files) => {
    const sdk = { calls: 0, async collectSignalsSnapshot() { this.calls++; return { observations: [] }; } };
    const realSetTimeout = global.setTimeout;
    global.setTimeout = (fn) => realSetTimeout(fn, 0);
    try { await probe.run(sdk, async (name) => files.includes(name), () => {}); } finally { global.setTimeout = realSetTimeout; }
    return sdk.calls;
  };
  assert.equal(await run(['go-second']), 2 * probe.ROUNDS + probe.WARMUP);
  assert.equal(await run(['go-second', 'go-warm']), 2 * (probe.ROUNDS + probe.WARMUP));
});

test('patch-main-activity (D-05d-6): espera de depurador no MainActivity gerado, idempotente', () => {
  const { patchMainActivity } = require('../scripts/patch-main-activity.js');
  const java = 'public class MainActivity extends CordovaActivity\n{\n    public void onCreate(Bundle b)\n    {\n        super.onCreate(savedInstanceState);\n        loadUrl(launchUrl);\n    }\n}';
  const once = patchMainActivity(java);
  assert.match(once, /super\.onCreate\(savedInstanceState\);[\s\S]*d05dwait[\s\S]*waitForDebugger[\s\S]*loadUrl/);
  assert.equal(patchMainActivity(once), once);
  assert.throws(() => patchMainActivity('class X {}'), /fora do formato/);
});

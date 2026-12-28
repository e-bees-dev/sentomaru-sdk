// O que o laboratorio prova SEM aparelho (docs/sdk/lab-eventos-especificacao-2026-11-18.md, secao 6, item 4): o mapeamento botao -> chamada,
// a recusa de `prod`, e que o log nao contem valor secreto. Roda o NUCLEO REAL (public/lab-core.js) com um facade falso e HTTP falso;
// nao prova o plugin nativo, o aparelho nem o servidor.
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import test from 'node:test';
import core from './public/lab-core.js';
import { loadConfig, makeFiles, makeHttp } from './lab-adapters.ts';

const CONFIG = JSON.parse(readFileSync(new URL('./lab-config.example.json', import.meta.url), 'utf8'));

// A versao vem do contrato: um aumento do catalogo nao pede edicao aqui.
const CATALOG_VERSION = JSON.parse(readFileSync(new URL('../../../contracts/sdk/signals-catalog-v1.json', import.meta.url), 'utf8')).version;

// Valores que NUNCA podem aparecer no log (o fake os devolve de proposito).
const SECRETS = {
  sessionId: 'sess-0123456789abcdef0123456789abcdef',
  signature: 'sig1=:MEUCIQDabcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJ=:',
  challengeToken: 'TOKEN_DO_DESAFIO_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
  attestation: 'QVRURVNUQVRJT05fQ0hBTExFTkdFX0JBU0U2NF9WQUxVRQ==',
  keyId: 'KEYID-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
  signalDetail: 'DETALHE-SECRETO-DO-SINAL-123456789012345',
  sealedContent: 'CONTEUDO-SELADO-SECRETO-abcdefghij0123456789',
};

function snapshot(extra = {}) {
  return {
    collectedAt: '2026-11-18T12:00:00.123Z', durationMs: 42,
    observations: [
      { capabilityId: 'root_indicated', version: '1.0.0', state: 'not_detected', source: 'device', observedAt: '2026-11-18T12:00:00.100Z', data: { z: 'b', a: SECRETS.signalDetail, ...extra } },
      { capabilityId: 'emulator_detected', version: '1.0.0', state: 'unknown', source: 'device', observedAt: '2026-11-18T12:00:00.110Z' },
    ],
  };
}

function fakeSdk({ state = 'enrolled', signError = null, failOn = null, override = null } = {}) {
  const calls = [];
  const rec = (name, value) => async (arg) => { calls.push({ name, arg }); if (failOn === name) throw Object.assign(new Error('x'), { code: 'Falha' + name }); return typeof value === 'function' ? value(arg) : value; };
  const sdk = {
    initialize: rec('initialize', null),
    state: rec('state', () => state),
    reenrollmentReason: rec('reenrollmentReason', null),
    enroll: rec('enroll', () => { state = 'enrolled'; return { installationId: 'i', keyId: SECRETS.keyId, sessionId: SECRETS.sessionId, hardwareStatus: 'h', attestationStatus: 'a' }; }),
    rotate: rec('rotate', { installationId: 'i', keyId: SECRETS.keyId, sessionId: SECRETS.sessionId }),
    reset: rec('reset', () => { state = 'not-enrolled'; return null; }),
    renewSession: rec('renewSession', SECRETS.sessionId),
    reattestationDue: rec('reattestationDue', false),
    reattest: rec('reattest', { outcome: 'completed', result: { sessionId: SECRETS.sessionId } }),
    reattestIfDue: rec('reattestIfDue', { outcome: 'notNow', reason: 'not_due', retryAfterMs: 1000 }),
    sealedConfigure: rec('sealedConfigure', null),
    sealedLoad: rec('sealedLoad', () => new TextEncoder().encode(SECRETS.sealedContent)),
    sealedString: rec('sealedString', SECRETS.sealedContent),
    collectSignals: rec('collectSignals', [{}, {}]),
    collectSignalsSnapshot: rec('collectSignalsSnapshot', () => snapshot()),
    sessionId: rec('sessionId', SECRETS.sessionId),
    sign: rec('sign', (r) => {
      if (signError && !r.targetUri.startsWith('https://api.hml.example')) throw Object.assign(new Error('x'), { code: signError });
      return { signature: SECRETS.signature, 'signature-input': 'sig1=("@method");keyid="' + SECRETS.keyId + '"', 'content-digest': 'sha-256=:AAAA:' };
    }),
  };
  if (override) for (const k of Object.keys(override)) sdk[k] = override[k];
  sdk.signalsHeader = (o) => signalsHeader(sdk, o); // o facade monta o cabecalho (src/signals.ts)
  return { sdk, calls };
}

function fakeHttp(statusFor = () => 200) {
  const posts = [];
  const http = {
    async post(url, headers, body) {
      posts.push({ url, headers, body });
      if (url === CONFIG.challengeUrl) {
        return { status: 201, text: JSON.stringify({ challengeId: 'c1', challenge: SECRETS.challengeToken, attestationChallenge: SECRETS.attestation, expiresAt: '2026-11-18T13:00:00Z' }) };
      }
      return { status: statusFor(url, headers, body), text: '{"code":"proof-required","sessionId":"' + SECRETS.sessionId + '"}' };
    },
  };
  return { http, posts };
}

function make(opts = {}) {
  const { sdk, calls } = fakeSdk(opts.sdk ? (opts.sdk.override === undefined && !('state' in opts.sdk) && !('failOn' in opts.sdk) && !('signError' in opts.sdk) ? { override: opts.sdk } : opts.sdk) : undefined);
  const { http, posts } = opts.http ? { http: opts.http, posts: [] } : fakeHttp(opts.status);
  const lines = []; const fileLines = [];
  const lab = core.createLab({
    sdk, http, config: 'config' in opts ? opts.config : CONFIG, framework: 'capacitor', userAgent: opts.userAgent, platform: opts.platform,
    sink: (l) => lines.push(l), files: { append: async (l) => { fileLines.push(l); } },
  });
  return { lab, calls, posts, lines, fileLines };
}
const names = (calls) => calls.map((c) => c.name);
const dedupe = (a) => a.filter((x, i) => x !== a[i - 1]);

// -------- botao -> chamada --------------------------------------------------------------------------------------------
test('cada botao chama no facade exatamente o que a tabela da especificacao diz', async () => {
  for (const g of core.GROUPS) {
    for (const b of g.buttons) {
      if (b.id === 'all' || b.id === 'policy') continue;
      const t = make();
      if (b.id === 'tamper' || b.id === 'replay') { await t.lab.press('signedOk'); t.calls.length = 0; }
      // wrongHost: o facade falso recusa host fora de api.hml.example, como o SDK real (HostNotAllowed)
      const t2 = b.id === 'wrongHost' ? make({ sdk: { signError: 'HostNotAllowed' } }) : t;
      await t2.lab.press(b.id);
      const got = dedupe(names(t2.calls));
      assert.deepEqual(got, dedupe(b.calls), `botao ${b.id}: chamadas ${got} != tabela ${b.calls}`);
    }
  }
});

test('Inicializar passa a configuracao do HML e deriva as URLs de renovacao e reatestacao da enrollmentUrl', async () => {
  const t = make();
  await t.lab.press('init');
  const a = t.calls[0].arg;
  assert.equal(a.environment, 'hml');
  assert.deepEqual(a.allowedHosts, ['api.hml.example']);
  assert.equal(a.renewalUrl, 'https://api.hml.example/v1/org.example/lab.example/hml/sessions');
  assert.equal(a.reattestationChallengeUrl, 'https://api.hml.example/v1/org.example/lab.example/hml/reattestations/challenges');
  assert.equal(a.reattestationSubmitUrl, 'https://api.hml.example/v1/org.example/lab.example/hml/reattestations');
});

test('Enroll envia o desafio como OBJETO (id, token, expiresAtEpochMs, attestationChallengeB64), nunca como string', async () => {
  const t = make();
  await t.lab.press('enroll');
  const enroll = t.calls.find((c) => c.name === 'enroll');
  assert.deepEqual(Object.keys(enroll.arg.challenge).sort(), ['attestationChallengeB64', 'expiresAtEpochMs', 'id', 'token']);
  assert.equal(enroll.arg.challenge.id, 'c1');
  assert.equal(enroll.arg.challenge.expiresAtEpochMs, Date.parse('2026-11-18T13:00:00Z'));
  const post = t.posts[0];
  assert.equal(post.url, CONFIG.challengeUrl);
  assert.equal(post.headers['X-Demo-User'], 'lab');
});

test('o desafio vindo do servidor sem campo obrigatorio nao chega ao SDK', async () => {
  const { sdk, calls } = fakeSdk();
  const lines = [];
  const http = { post: async () => ({ status: 201, text: '{"challengeId":"c1"}' }) };
  const lab = core.createLab({ sdk, http, config: CONFIG, sink: (l) => lines.push(l) });
  await lab.press('enroll');
  assert.equal(calls.filter((c) => c.name === 'enroll').length, 0);
  assert.match(lines[0], /^SentomaruLab Enroll ERRO ChallengeInvalid/);
});

test('iOS: reatestacao e ativo selado devolvem Unimplemented e o lab mostra N/A (contrato: Android apenas); no Android seguem como ERRO', async () => {
  for (const platform of ['ios', 'android']) {
    const { sdk } = fakeSdk();
    for (const m of ['reattestationDue', 'reattestIfDue', 'sealedConfigure', 'sealedLoad', 'sealedString']) {
      sdk[m] = async () => { throw Object.assign(new Error(m), { code: 'Unimplemented' }); };
    }
    const lines = [];
    const lab = core.createLab({ sdk, http: fakeHttp().http, config: CONFIG, platform, sink: (l) => lines.push(l) });
    for (const id of ['reattestDue', 'reattestIfDue', 'sealedConfig', 'sealedLoad', 'sealedStr']) await lab.press(id);
    if (platform === 'ios') {
      assert.equal(lines.filter((l) => / N\/A sem equivalente no iOS/.test(l)).length, 5, lines.join('\n'));
      assert.equal(lines.filter((l) => /ERRO/.test(l)).length, 0);
    } else {
      assert.equal(lines.filter((l) => /ERRO Unimplemented/.test(l)).length, 5);
    }
  }
});

test('E15 no iOS: Unimplemented vira N/A (Android apenas), no Android continua ERRO', async () => {
  for (const platform of ['ios', 'android']) {
    const { sdk } = fakeSdk();
    sdk.reattest = async () => { throw Object.assign(new Error('x'), { code: 'Unimplemented' }); };
    const lines = [];
    const lab = core.createLab({ sdk, http: fakeHttp().http, config: CONFIG, platform, sink: (l) => lines.push(l) });
    await lab.runMode('policy');
    const e15 = lines.find((l) => /SentomaruLab E15 /.test(l));
    assert.match(e15, platform === 'ios' ? /E15 N\/A sem equivalente no iOS/ : /E15 ERRO Unimplemented/);
  }
});

test('POST assinado envia exatamente os cabecalhos que o sign devolveu e o corpo assinado', async () => {
  const t = make();
  await t.lab.press('signedOk');
  const sign = t.calls.find((c) => c.name === 'sign').arg;
  assert.equal(sign.method, 'POST');
  assert.equal(new TextDecoder().decode(sign.body), t.posts[0].body);
  assert.equal(t.posts[0].headers.signature, SECRETS.signature);
  assert.equal(t.posts[0].headers['X-Demo-User'], 'lab');
});

test('adulterar muda o corpo e repetir reenvia o mesmo, ambos com os cabecalhos antigos', async () => {
  const t = make();
  await t.lab.press('signedOk'); await t.lab.press('tamper'); await t.lab.press('replay');
  const [ok, tamper, replay] = t.posts;
  assert.notEqual(tamper.body, ok.body);
  assert.equal(tamper.headers.signature, ok.headers.signature);
  assert.equal(replay.body, ok.body);
  assert.equal(replay.headers.signature, ok.headers.signature);
  assert.equal(t.calls.filter((c) => c.name === 'sign').length, 1, 'adulterar e repetir nao assinam de novo');
});

test('adulterar e repetir sem o POST valido antes avisam e nao enviam nada', async () => {
  const t = make();
  await t.lab.press('tamper'); await t.lab.press('replay');
  assert.equal(t.posts.length, 0);
  assert.match(t.lines[0], /Rode antes o POST assinado valido/);
});

test('rajada assina e envia 20 requisicoes e conta aceitas e recusadas', async () => {
  let n = 0;
  const t = make({ status: () => (++n <= 15 ? 200 : 429) });
  await t.lab.press('burst');
  assert.equal(t.posts.length, 20);
  assert.equal(t.calls.filter((c) => c.name === 'sign').length, 20);
  assert.match(t.lines[0], /Rajada 20 OK 15 aceitas, 5 recusadas/);
});

test('assinar para outro host: o SDK recusa antes de assinar e o app nao envia nada', async () => {
  const t = make({ sdk: { signError: 'HostNotAllowed' } });
  await t.lab.press('wrongHost');
  assert.equal(t.posts.length, 0);
  assert.match(t.lines[0], /Outro host OK recusado antes de assinar: HostNotAllowed/);
});

// -------- eventos das politicas ------------------------------------------------------------------------------------------
test('os eventos das politicas rodam E01..E15 na ordem, inicializando e inscrevendo sozinhos quando precisa', async () => {
  const t = make({ sdk: { state: 'not-enrolled' } });
  await t.lab.press('policy');
  const ids = t.lines.map((l) => /^SentomaruLab (E\d\d[ab]?) /.exec(l)?.[1]).filter(Boolean);
  assert.deepEqual(ids, ['E01', 'E02', 'E03', 'E04', 'E05', 'E06', 'E07', 'E08a', 'E08b', 'E09', 'E10', 'E11', 'E12', 'E13', 'E14', 'E15']);
  assert.deepEqual(names(t.calls).slice(0, 4), ['initialize', 'collectSignalsSnapshot', 'state', 'enroll']); // o snapshot do init le a versao real do SO
  // E01/E02: sem prova, nada assinado; E04/E05: sinais RASP; E05: assinatura esperada errada
  const raspCalls = t.calls.filter((c) => c.name === 'collectSignalsSnapshot' && c.arg && c.arg.rasp);
  assert.equal(raspCalls.length, 4); // E04, E05, E06, E07
  assert.deepEqual(raspCalls[1].arg.expectedSignerDigests, ['0'.repeat(64)]);
  assert.equal(raspCalls[0].arg.expectedSignerDigests, undefined);
  // E08a e E08b usam o MESMO id de operacao
  const rep = t.posts.filter((p) => p.url.endsWith('/lab/repetivel'));
  assert.equal(rep.length, 2);
  assert.equal(rep[0].headers['x-sentomaru-operation-id'], rep[1].headers['x-sentomaru-operation-id']);
  // E14: 3 resets + 3 enrolls; E15 reatesta
  assert.equal(t.calls.filter((c) => c.name === 'reset').length, 3);
  assert.equal(names(t.calls).at(-1), 'reattest');
  // o alvo das rotas e a labBase
  assert.ok(t.posts.some((p) => p.url === 'https://api.hml.example/lab/sensivel'));
  assert.ok(t.posts.some((p) => p.url === 'https://api.hml.example/lab/transferir'));
});

test('eventos com sinais levam x-sentomaru-signals no sign (optional) e na requisicao, igual', async () => {
  const t = make();
  await t.lab.press('policy');
  const withSignals = t.calls.filter((c) => c.name === 'sign' && c.arg.optional && c.arg.optional['x-sentomaru-signals']);
  assert.equal(withSignals.length, 4);
  const post = t.posts.find((p) => p.url.endsWith('/sensivel'));
  assert.equal(post.headers['x-sentomaru-signals'], withSignals[2].arg.optional['x-sentomaru-signals']);
});

test('falha de ambiente (enroll recusado) para o roteiro de eventos sem disparar nenhum', async () => {
  const { sdk, calls } = fakeSdk({ state: 'not-enrolled' });
  sdk.enroll = async () => { throw Object.assign(new Error('ChallengeRejected'), { code: 'ChallengeRejected' }); };
  const { http, posts } = fakeHttp();
  const lines = [];
  const lab = core.createLab({ sdk, http, config: CONFIG, sink: (l) => lines.push(l) });
  await lab.press('policy');
  assert.equal(lines.filter((l) => /SentomaruLab E\d\d/.test(l)).length, 0);
  assert.ok(lines.some((l) => /parou: falha de ambiente/.test(l)));
  assert.equal(posts.filter((p) => !p.url.endsWith('challenges')).length, 0);
  assert.ok(!names(calls).includes('sign'));
});

test('enroll recusado pelo servidor imprime attestation-reason e server-code, sem texto livre', async () => {
  const { sdk } = fakeSdk({ state: 'not-enrolled' });
  const { http } = fakeHttp();
  for (const [message, expected] of [
    ['ServerRejected:INVALID attestation-reason=app_id_mismatch server-code=hardware-not-proven', 'attestation-reason=app_id_mismatch server-code=hardware-not-proven'],
    ['ServerRejected:INVALID server-code=hardware-not-proven', 'server-code=hardware-not-proven'],
    ['ServerRejected:INVALID attestation-reason=Call-0800 server-code=hardware-not-proven', 'server-code=hardware-not-proven'],
  ]) {
    sdk.enroll = async () => { throw Object.assign(new Error(message), { code: 'ServerRejected:INVALID' }); };
    const lines = [];
    const lab = core.createLab({ sdk, http, config: CONFIG, sink: (l) => lines.push(l) });
    await lab.press('enroll');
    const l = lines.find((x) => /Enroll ERRO/.test(x));
    assert.ok(l && l.endsWith('ERRO ServerRejected:INVALID ' + expected), l);
  }
});

test('o roteiro completo segue a ordem do contrato e nao repete o Enroll quando ja inscrito', async () => {
  const t = make({ sdk: { state: 'enrolled' } });
  await t.lab.press('all');
  assert.ok(t.lines.some((l) => /SentomaruLab Enroll OK ja inscrito/.test(l)));
  assert.ok(!names(t.calls).includes('enroll'));
  assert.match(t.lines.at(-1), /Roteiro completo OK N\/A=\d+/);
});

test('o resumo do roteiro completo so diz OK sem passo em ERRO, lista os passos em ERRO e conta os N/A', async () => {
  const bom = make({ sdk: { state: 'enrolled' } });
  await bom.lab.press('all');
  assert.match(bom.lines.at(-1), /Roteiro completo OK .*N\/A=\d+/);
  const ruim = make({ sdk: { state: 'enrolled', failOn: 'renewSession' } });
  await ruim.lab.press('all');
  const last = ruim.lines.at(-1);
  assert.match(last, /Roteiro completo ERRO passos em ERRO: .*Renovar.*N\/A=\d+/i);
  assert.doesNotMatch(last, /Roteiro completo OK/);
});

// -------- so HML ---------------------------------------------------------------------------------------------------------
test('prod e recusado antes de qualquer chamada ao SDK, em todos os botoes que falam com ele', async () => {
  for (const env of ['prod', 'production', 'Hml', '']) {
    for (const id of ['init', 'all', 'policy', 'enroll', 'signedOk']) {
      const t = make({ config: { ...CONFIG, environment: env } });
      await t.lab.press(id);
      assert.deepEqual(t.calls.filter((c) => c.name !== 'state'), [], `${env}/${id}: nao pode chamar o SDK`);
      assert.equal(t.posts.length, 0, `${env}/${id}: nao pode falar com a rede`);
      assert.ok(t.lines.some((l) => /ERRO ConfigurationError/.test(l) && /RECUSADO/.test(l)), `${env}/${id}: a recusa aparece no log`);
    }
  }
});

test('a fumaca D22 tambem recusa prod (initialize FAIL) mas nao chama initialize', async () => {
  const t = make({ config: { ...CONFIG, environment: 'prod' } });
  await t.lab.press('smoke');
  assert.ok(t.lines.includes('SentomaruSmoke: SMOKE capacitor initialize FAIL ConfigurationError'));
  assert.ok(!names(t.calls).includes('initialize'));
});

test('sem lab-config.json nada fala com o servidor e o motivo aparece', async () => {
  const t = make({ config: null });
  await t.lab.press('init');
  assert.match(t.lines[0], /ERRO ConfigurationError sem lab-config\.json/);
  assert.equal(t.lab.configOk(), false);
});

test('campos obrigatorios e https sao exigidos', () => {
  assert.equal(core.validateConfig({ ...CONFIG, labBase: undefined }).ok, false);
  assert.equal(core.validateConfig({ ...CONFIG, enrollmentUrl: 'http://x.example/installations' }).ok, false);
  assert.equal(core.validateConfig(CONFIG).ok, true);
});

// -------- fumaca D22 -------------------------------------------------------------------------------------------------------
test('a fumaca D22 imprime as linhas que ops/devices/a9-d22-hibridos.sh avaliar le', async () => {
  const t = make();
  await t.lab.press('smoke');
  const smoke = t.lines.filter((l) => l.startsWith('SentomaruSmoke: '));
  assert.deepEqual(smoke, [
    'SentomaruSmoke: SMOKE capacitor initialize OK', 'SentomaruSmoke: SMOKE capacitor state OK', 'SentomaruSmoke: SMOKE capacitor collectSignals OK',
    'SentomaruSmoke: SMOKE capacitor collectSignalsSnapshot OK', 'SentomaruSmoke: SMOKE capacitor sessionId OK', 'SentomaruSmoke: SMOKE capacitor DONE',
  ]);
  assert.deepEqual(names(t.calls), ['initialize', 'state', 'collectSignals', 'collectSignalsSnapshot', 'sessionId']);
});

test('a fumaca D22 funciona sem lab-config.json (e offline) e reporta FAIL com o codigo quando o SDK falha', async () => {
  const { sdk } = fakeSdk();
  sdk.collectSignals = async () => { throw Object.assign(new Error('x'), { code: 'NotInitialized' }); };
  const lines = [];
  const lab = core.createLab({ sdk, http: { post: async () => { throw new Error('sem rede'); } }, config: null, framework: 'cordova', sink: (l) => lines.push(l) });
  await lab.press('smoke');
  assert.ok(lines.includes('SentomaruSmoke: SMOKE cordova collectSignals FAIL NotInitialized'));
  assert.ok(lines.includes('SentomaruSmoke: SMOKE cordova DONE'));
});

test('o script de aparelho avalia a saida da fumaca como PASS', async () => {
  const { execFileSync } = await import('node:child_process');
  const { writeFileSync, mkdtempSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const t = make();
  await t.lab.press('smoke');
  const dir = mkdtempSync(join(tmpdir(), 'd22-'));
  const file = join(dir, 'logcat.txt');
  writeFileSync(file, t.lines.filter((l) => l.startsWith('SentomaruSmoke')).join('\n') + '\n');
  const out = execFileSync('bash', [new URL('../../../ops/devices/a9-d22-hibridos.sh', import.meta.url).pathname, 'avaliar', 'capacitor', file], { encoding: 'utf8' });
  assert.match(out, /D22 capacitor PASS/);
});

// -------- log sem segredo ------------------------------------------------------------------------------------------------------
test('nenhuma linha do log (tela, console e lab.log) contem valor secreto, nem no roteiro de eventos', async () => {
  const t = make();
  await t.lab.press('all');
  await t.lab.press('policy');
  await t.lab.flush();
  const all = [...t.lines, ...t.fileLines].join('\n');
  assert.ok(t.lines.length >= 30, 'linhas: ' + t.lines.length);
  for (const [k, v] of Object.entries(SECRETS)) assert.ok(!all.includes(v), `o log vazou ${k}`);
  assert.ok(!all.includes(SECRETS.signature.slice(8, 40)));
  // lab.log recebe as mesmas linhas, com carimbo de hora
  assert.equal(t.fileLines.length, t.lines.length);
  assert.match(t.fileLines[0], /^\d{4}-\d\d-\d\dT[\d:.]+Z SentomaruLab /);
});

test('toda linha de botao tem a forma SentomaruLab <botao> OK|ERRO <codigo>|HTTP <status>', async () => {
  const t = make();
  await t.lab.press('all');
  for (const l of t.lines.filter((x) => x.startsWith('SentomaruLab '))) assert.match(l, /^SentomaruLab .+? (OK|ERRO \S+|HTTP \d+)( |$)/, l);
});

test('uma excecao do SDK com valor secreto na mensagem e redigida', async () => {
  const { sdk } = fakeSdk();
  sdk.renewSession = async () => { throw Object.assign(new Error('falhou com ' + SECRETS.sessionId + ' e Bearer abc.def.ghi'), { code: 'RenewalBackoff' }); };
  const lines = [];
  const lab = core.createLab({ sdk, http: fakeHttp().http, config: CONFIG, sink: (l) => lines.push(l) });
  await lab.press('renew');
  assert.equal(lines.length, 1);
  assert.ok(!lines[0].includes(SECRETS.sessionId) && !lines[0].includes('abc.def'));
  assert.match(lines[0], /ERRO RenewalBackoff/);
});

test('redact apaga uuid, base64 longo, Bearer e atribuicoes com nome de segredo, e preserva texto comum', () => {
  assert.equal(core.redact('ok 123e4567-e89b-12d3-a456-426614174000'), 'ok [oculto]');
  assert.equal(core.redact('x ' + 'A'.repeat(40)), 'x [oculto]');
  assert.equal(core.redact('Authorization: Bearer abc'), 'Authorization: [oculto]');
  assert.equal(core.redact('sessionId=abc'), '[oculto]');
  assert.equal(core.redact('E05 HTTP 403 [APP_SIGNING_DIGEST_MISMATCH]'), 'E05 HTTP 403 [APP_SIGNING_DIGEST_MISMATCH]');
});

// -------- cabecalho de sinais (a montagem e do facade: sdk/capacitor/test/signals.test.ts) ----------------------------------------
test('o laboratorio nao monta o cabecalho: o facade monta e o valor vai em optional do sign; sem signalsHeader no facade o evento falha antes do sign', async () => {
  const t = fakeSdk();
  await core.createLab({ sdk: t.sdk, http: fakeHttp().http, config: CONFIG, sink: () => {} }).press('policy');
  const withSignals = t.calls.filter((c) => c.name === 'sign' && c.arg.optional && c.arg.optional['x-sentomaru-signals']);
  assert.ok(withSignals.length > 0);
  for (const c of withSignals) assert.ok(c.arg.optional['x-sentomaru-signals'].startsWith(`{"catalogVersion":"${CATALOG_VERSION}","collectedAt":"`));
  const bare = fakeSdk();
  delete bare.sdk.signalsHeader;
  const lines = [];
  await core.createLab({ sdk: bare.sdk, http: fakeHttp().http, config: CONFIG, sink: (l) => lines.push(l) }).press('policy');
  assert.ok(lines.some((l) => /ERRO ChannelError/.test(l)), lines.join('\n'));
  assert.ok(!bare.calls.some((c) => c.name === 'sign' && c.arg.optional && c.arg.optional['x-sentomaru-signals']));
});

test('com expectedSignerDigest no config, os sinais normais levam o digest real; so o E05 usa o zerado; sem o campo, so RASP', async () => {
  const DIGEST = 'ab'.repeat(32);
  async function seen(config) {
    const t = fakeSdk();
    const orig = t.sdk.signalsHeader;
    const opts = [];
    t.sdk.signalsHeader = (o) => { opts.push(o); return orig(o); };
    await core.createLab({ sdk: t.sdk, http: fakeHttp().http, config, sink: () => {} }).press('policy');
    return opts;
  }
  const withDigest = await seen(Object.assign({}, CONFIG, { expectedSignerDigest: DIGEST }));
  const zero = '0'.repeat(64);
  assert.equal(withDigest.filter((o) => o.expectedSignerDigests && o.expectedSignerDigests[0] === zero).length, 1);
  assert.ok(withDigest.filter((o) => o.expectedSignerDigests && o.expectedSignerDigests[0] === DIGEST).length >= 3);
  assert.ok(withDigest.every((o) => o.expectedSignerDigests));
  const without = await seen(CONFIG);
  assert.equal(without.filter((o) => o.expectedSignerDigests).length, 1);
  assert.equal(core.validateConfig(Object.assign({}, CONFIG, { expectedSignerDigest: 'xx' }), 'android').config.expectedSignerDigest, null);
  assert.equal(core.validateConfig(Object.assign({}, CONFIG, { expectedSignerDigest: DIGEST }), 'android').config.expectedSignerDigest, DIGEST);
});

// -------- disparo sem toque --------------------------------------------------------------------------------------------------------
test('o argumento de lancamento escolhe o roteiro: URL, query e flags', () => {
  assert.equal(core.parseLaunchMode('sentomarulab://lab?mode=auto'), 'auto');
  assert.equal(core.parseLaunchMode('sentomarulab://lab?mode=policy'), 'policy');
  assert.equal(core.parseLaunchMode('file:///index.html?labmode=policy'), 'policy');
  assert.equal(core.parseLaunchMode('-labauto'), 'auto');
  assert.equal(core.parseLaunchMode('-labpolicy'), 'policy');
  assert.equal(core.parseLaunchMode('sentomarulab://lab?mode=prod'), null);
  assert.equal(core.parseLaunchMode(''), null);
  assert.equal(core.parseLaunchMode(undefined), null);
});

test('reset antes do roteiro: URL ?reset=1 e flag -labreset; o roteiro inscreve de novo e nao ha reset sem pedir', async () => {
  assert.equal(core.parseLaunchReset('sentomarulab://lab?mode=policy&reset=1'), true);
  assert.equal(core.parseLaunchReset('sentomarulab://lab?reset=true&mode=auto'), true);
  assert.equal(core.parseLaunchReset('-labauto -labreset'), true);
  assert.equal(core.parseLaunchReset('sentomarulab://lab?mode=policy'), false);
  assert.equal(core.parseLaunchReset('sentomarulab://lab?mode=policy&reset=0'), false);
  assert.equal(core.parseLaunchReset(undefined), false);
  const a = make(); await a.lab.runMode('auto', { reset: true });
  assert.deepEqual(names(a.calls).slice(0, 3), ['initialize', 'collectSignalsSnapshot', 'reset']);
  assert.deepEqual(names(a.calls).filter((n) => n === 'initialize' || n === 'reset').slice(0, 3), ['initialize', 'reset', 'initialize']);
  assert.ok(a.lines.some((l) => l.includes('Reset inicial (identidade herdada) OK')));
  const b = make(); await b.lab.runMode('auto');
  assert.ok(!b.lines.some((l) => l.includes('Reset inicial')));
});

test('Inicializar e Enroll imprimem versao do SO e os dois estados da concessao, nunca segredos', async () => {
  const ios = make({ userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit' });
  await ios.lab.press('init'); await ios.lab.press('enroll');
  assert.ok(ios.lines.some((l) => l.includes('Inicializar OK ambiente capacitor/android iOS 18.1')) || ios.lines.some((l) => l.includes('iOS 18.1')));
  assert.ok(ios.lines.some((l) => l.includes('hardwareStatus=h; attestationStatus=a')));
  const droid = make({ userAgent: 'Mozilla/5.0 (Linux; Android 15; DEVICE-MODEL-X) AppleWebKit' });
  await droid.lab.press('init');
  assert.ok(droid.lines.some((l) => l.includes('Android 15')));
  await droid.lab.press('enroll');
  assert.ok(droid.lines.some((l) => l.includes('hardwareStatus=h; attestationStatus=a')), 'o Enroll no Android imprime os estados');
  assert.ok(!droid.lines.join('\n').includes('DEVICE-MODEL-X'));
  assert.equal(core.osVersionOf('x'), 'desconhecida');
});

test('Inicializar imprime a versao real do SO lida do snapshot nativo, nao a do user agent congelado', async () => {
  const snap = (release) => () => ({ collectedAt: 't', durationMs: 1, observations: [
    { capabilityId: 'os_version', version: '1.0.0', state: 'DETECTED', source: 'client_observed', observedAt: 't', data: { platform: 'ios', release } }] });
  const frozen = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit';
  const ios = make({ platform: 'ios', userAgent: frozen, sdk: { collectSignalsSnapshot: snap('27.2.1') } });
  await ios.lab.press('init');
  const line = ios.lines.find((l) => l.includes('Inicializar OK'));
  assert.ok(line.includes('iOS 27.2.1'), line);
  assert.ok(!line.includes('18.7'), 'o numero congelado do WebView nao aparece');
  const droid = make({ platform: 'android', userAgent: 'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit', sdk: { collectSignalsSnapshot: snap('15') } });
  await droid.lab.press('init');
  assert.ok(droid.lines.find((l) => l.includes('Inicializar OK')).includes('Android 15'));
  // sem a observacao (SDK antigo, erro, texto livre): cai no user agent e diz que ele e congelado
  const none = make({ platform: 'ios', userAgent: frozen, sdk: { collectSignalsSnapshot: () => ({ observations: [] }) } });
  await none.lab.press('init');
  const l2 = none.lines.find((l) => l.includes('Inicializar OK'));
  assert.ok(l2.includes('iOS 18.7') && l2.includes('congelado'), l2);
  const boom = make({ platform: 'ios', userAgent: frozen, sdk: { collectSignalsSnapshot: () => { throw new Error('x'); } } });
  await boom.lab.press('init');
  assert.ok(boom.lines.find((l) => l.includes('Inicializar OK')).includes('congelado'));
  assert.equal(core.osVersionFromSnapshot({ observations: [{ capabilityId: 'os_version', state: 'DETECTED', data: { release: 'x y;rm' } }] }, 'ios'), null);
  assert.equal(core.osVersionFromSnapshot(null, 'ios'), null);
});

test('runMode(policy) roda o roteiro completo e depois os eventos; runMode(auto) so o roteiro', async () => {
  const a = make(); await a.lab.runMode('auto');
  assert.ok(!a.lines.some((l) => /SentomaruLab E01/.test(l)));
  const p = make(); await p.lab.runMode('policy');
  assert.ok(p.lines.some((l) => /Roteiro completo OK N\/A=\d+/.test(l)) && p.lines.some((l) => /SentomaruLab E15/.test(l)));
  assert.equal(core.validateConfig({ ...CONFIG, autorun: 'policy' }).config.autorun, 'policy');
  assert.equal(core.validateConfig({ ...CONFIG, autorun: 'xx' }).config.autorun, null);
});

test('um segundo toque durante a execucao e recusado em vez de rodar em paralelo', async () => {
  const t = make();
  const first = t.lab.press('all');
  await t.lab.press('init');
  await first;
  assert.ok(t.lines.some((l) => /SentomaruLab Ocupado ERRO Busy/.test(l)));
});

// -------- adaptadores do Capacitor ----------------------------------------------------------------------------------------------------
test('makeHttp envia o corpo como string crua, devolve status e texto e traduz falha de rede', async () => {
  let sent;
  const http = makeHttp(async (o) => { sent = o; return { status: 401, data: { code: 'x' } }; });
  const r = await http.post('https://h.example/p', { a: 'b' }, '{"lab":"ok"}');
  assert.equal(sent.data, '{"lab":"ok"}');
  assert.equal(sent.method, 'POST');
  assert.deepEqual(r, { status: 401, text: '{"code":"x"}' });
  const down = makeHttp(async () => { throw new Error('offline'); });
  await assert.rejects(down.post('https://h.example/p', {}, '{}'), (e) => e.code === 'NetworkError');
});

test('makeFiles grava em lab.log e loadConfig devolve null sem arquivo ou com erro', async () => {
  let got;
  await makeFiles(async (o) => { got = o; }).append('linha\n');
  assert.deepEqual(got, { path: 'lab.log', data: 'linha\n' });
  assert.equal(await loadConfig(async () => ({ ok: false, json: async () => ({}) })), null);
  assert.equal(await loadConfig(async () => { throw new Error('x'); }), null);
  assert.deepEqual(await loadConfig(async () => ({ ok: true, json: async () => ({ a: 1 }) })), { a: 1 });
});

test('o exemplo de configuracao so traz valores .example e a configuracao real fica fora do git', () => {
  assert.match(CONFIG.enrollmentUrl, /\.example\//);
  assert.equal(CONFIG.environment, 'hml');
  const ignore = readFileSync(new URL('./.gitignore', import.meta.url), 'utf8');
  assert.match(ignore, /^lab-config\.json$/m);
  assert.match(ignore, /^public\/lab-config\.json$/m);
});

test('os dois escopos do HML e o app unico estao fixados', () => {
  assert.equal(core.LAB_APP_ID, 'br.com.ebees.sentomaru.lab');
  assert.equal(core.SCOPES.android.app, 'lab-android');
  assert.equal(core.SCOPES.ios.app, 'lab-ios');
  assert.equal(core.SCOPES.android.base, 'https://exemplos-hml.sentomaru.com.br/android');
  assert.equal(core.SCOPES.ios.base, 'https://exemplos-hml.sentomaru.com.br/ios');
});

// -------- pela fachada real do Capacitor ------------------------------------------------------------------------------------------
import { createSentomaru } from '../src/bridge.ts';
import { signalsHeader } from '../src/signals.ts';

test('pela fachada real: enroll leva o desafio como objeto, sign leva corpo em Base64 e sinais em optional, E01..E15 completos', async () => {
  const calls = [];
  const replies = {
    state: () => 'NotEnrolled', enroll: () => ({ installationId: 'i' }), reset: () => null, reattest: () => ({ outcome: 'completed', result: {} }),
    collectSignalsSnapshot: () => snapshot(), sign: () => ({ signature: SECRETS.signature }), sessionId: () => SECRETS.sessionId,
  };
  const facade = createSentomaru({ call: async (method, args) => { calls.push({ method, args }); return replies[method] ? replies[method]() : null; } });
  const sdk = Object.assign({}, facade, { signalsHeader: (o) => signalsHeader(facade, o) });
  const { http } = fakeHttp();
  const lines = [];
  await core.createLab({ sdk, http, config: CONFIG, sink: (l) => lines.push(l) }).press('policy');
  const enroll = calls.find((c) => c.method === 'enroll');
  assert.deepEqual(Object.keys(enroll.args.challenge).sort(), ['attestationChallengeB64', 'expiresAtEpochMs', 'id', 'token']);
  const signs = calls.filter((c) => c.method === 'sign');
  for (const s of signs) assert.match(s.args.body, /^[A-Za-z0-9+/]+={0,2}$/);
  assert.equal(signs.filter((s) => s.args.optional?.['x-sentomaru-signals']).length, 4);
  assert.equal(lines.filter((l) => /^SentomaruLab E\d\d/.test(l)).length, 16);
});

// -------- preparo do projeto Android gerado ----------------------------------------------------------------------------------------------
import * as prep from './scripts/prepare-android.mjs';

test('prepare-android: filtro de intent do disparo sem toque, idempotente, e a versao do SDK e a do plugin', () => {
  const xml = '<manifest><application><activity android:name=".MainActivity">\n<intent-filter><action android:name="android.intent.action.MAIN" /></intent-filter>\n</activity></application></manifest>';
  const once = prep.patchManifest(xml);
  assert.match(once, /android:scheme="sentomarulab" android:host="lab"/);
  assert.equal(prep.patchManifest(once), once);
  assert.throws(() => prep.patchManifest('<manifest/>'));
  const gradle = readFileSync(new URL('../android/build.gradle', import.meta.url), 'utf8');
  assert.match(gradle, new RegExp(`def sentomaruSdkVersion = "${prep.SDK_VERSION.replace(/\./g, '\\.')}"`));
});

test('prepare-android: so o que e do laboratorio (o modulo do plugin entra sozinho, C2); variaveis e propriedades idempotentes', () => {
  for (const gone of ['patchSettings', 'patchCapacitorBuild', 'patchRootBuild', 'patchAppBuild', 'labGradle']) assert.equal(prep[gone], undefined, `${gone} nao e mais necessario`);
  const vars = 'ext {\n    minSdkVersion = 23\n    compileSdkVersion = 35\n}';
  assert.match(prep.patchVariables(vars), /minSdkVersion = 28[\s\S]*compileSdkVersion = 36/);
  assert.equal(prep.patchGradleProperties(prep.patchGradleProperties('a=b\n')).match(/suppressUnsupportedCompileSdk/g).length, 1);
});

test('prepare-android: espera de depurador (D-05d) e log da sonda, idempotentes', () => {
  const java = 'public class MainActivity extends BridgeActivity {}';
  const once = prep.patchMainActivity(java);
  assert.match(once, /d05dwait[\s\S]*Debug\.waitForDebugger/);
  assert.equal(prep.patchMainActivity(once), once);
  assert.throws(() => prep.patchMainActivity('class X {}'), /fora do formato/);
  assert.equal(JSON.parse(prep.patchProbeConfig('{"appId":"a"}')).loggingBehavior, 'production');
});

// -------- iOS: Podfile, Info.plist e podspecs ---------------------------------------------------------------------------------------
import * as prepIos from './scripts/prepare-ios.mjs';

const PODFILE = "platform :ios, '14.0'\nuse_frameworks!\n\ndef capacitor_pods\n  pod 'Capacitor', :path => 'x'\nend\n\ntarget 'App' do\n  capacitor_pods\n  # Add your Pods here\nend\n\npost_install do |installer|\n  assertDeploymentTarget(installer)\nend\n";

test('prepare-ios: Podfile ganha os quatro pods do SDK depois de capacitor_pods, piso 15.0 e pods do Capacitor elevados; idempotente', () => {
  const once = prepIos.patchPodfile(PODFILE, '../../../..');
  assert.match(once, /platform :ios, '15\.0'/);
  for (const n of prepIos.SDK_PODS) assert.match(once, new RegExp(`  pod '${n}', :path => '\\.\\./\\.\\./\\.\\./\\.\\.'`));
  assert.ok(once.indexOf('# Add your Pods here') < once.indexOf("pod 'SentomaruCore'"));
  assert.match(once, /IPHONEOS_DEPLOYMENT_TARGET'\] = '15\.0'/);
  assert.equal(prepIos.patchPodfile(once, '../../../..'), once);
  assert.throws(() => prepIos.patchPodfile("platform :ios, '14.0'\n", '..'));
});

test('prepare-ios: bundle id proprio do lab Capacitor no pbxproj (B6), idempotente e sobrescrevivel', () => {
  const generated = 'PRODUCT_BUNDLE_IDENTIFIER = br.com.ebees.sentomaru.lab;\nPRODUCT_BUNDLE_IDENTIFIER = br.com.ebees.sentomaru.lab;';
  const once = prepIos.patchPbxproj(generated);
  assert.equal(once, 'PRODUCT_BUNDLE_IDENTIFIER = br.com.ebees.sentomaru.lab.capacitor;\nPRODUCT_BUNDLE_IDENTIFIER = br.com.ebees.sentomaru.lab.capacitor;');
  assert.equal(prepIos.patchPbxproj(once), once);
  assert.equal(prepIos.patchPbxproj(once, 'br.com.ebees.sentomaru.lab'), generated);
  assert.notEqual(prepIos.LAB_IOS_BUNDLE_ID, 'br.com.ebees.sentomaru.flutter');
});

test('prepare-ios: entitlement de App Attest ligado ao alvo App no pbxproj, idempotente', () => {
  const gen = '\t\t\t\tPRODUCT_BUNDLE_IDENTIFIER = br.com.ebees.sentomaru.lab;\n';
  const once = prepIos.patchPbxproj(gen);
  assert.match(once, /CODE_SIGN_ENTITLEMENTS = App\/App\.entitlements;\n\t+PRODUCT_BUNDLE_IDENTIFIER = br\.com\.ebees\.sentomaru\.lab\.capacitor;/);
  assert.equal(prepIos.patchPbxproj(once), once);
  assert.match(prepIos.ENTITLEMENTS, /com\.apple\.developer\.devicecheck\.appattest-environment<\/key>\s*<string>development</);
});

test('prepare-ios: piso no pbxproj e esquema de URL do disparo sem toque no Info.plist, idempotentes', () => {
  assert.equal(prepIos.patchPbxproj('IPHONEOS_DEPLOYMENT_TARGET = 14.0;\nIPHONEOS_DEPLOYMENT_TARGET = 14.0;'), 'IPHONEOS_DEPLOYMENT_TARGET = 15.0;\nIPHONEOS_DEPLOYMENT_TARGET = 15.0;');
  const plist = '<plist><dict>\n<key>A</key><string>b</string>\n</dict></plist>';
  const once = prepIos.patchInfoPlist(plist);
  assert.match(once, /<key>CFBundleURLSchemes<\/key>\s*<array>\s*<string>sentomarulab<\/string>/);
  assert.equal(prepIos.patchInfoPlist(once), once);
  assert.throws(() => prepIos.patchInfoPlist('<plist/>'));
  // iOS recente aborta um app sem ciclo de vida de cenas: o manifesto vem com o storyboard Main e o SceneDelegate repassa as URLs
  assert.match(once, /UIApplicationSceneManifest[\s\S]*UISceneStoryboardFile<\/key>\s*<string>Main<\/string>/);
  const del = prepIos.patchAppDelegate('class AppDelegate {}\n');
  assert.match(del, /class SceneDelegate: UIResponder, UIWindowSceneDelegate/);
  assert.match(del, /openURLContexts/);
  assert.equal(prepIos.patchAppDelegate(del), del);
});

test('iOS do plugin: package.json aponta ios-bridge, o podspec tem o nome que o cap sync deriva e cada pod do SDK lista fontes que existem', () => {
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  assert.equal(pkg.capacitor.ios.src, 'ios-bridge');
  const spec = readFileSync(new URL('../EbeesSentomaruCapacitor.podspec', import.meta.url), 'utf8');
  assert.match(spec, /s\.name\s*=\s*'EbeesSentomaruCapacitor'/);
  for (const f of spec.match(/'ios-bridge\/[^']+'/g)) assert.ok(existsSync(new URL('../' + f.slice(1, f.indexOf('/*')), import.meta.url)), f);
  for (const n of prepIos.SDK_PODS) {
    const p = readFileSync(new URL(`../../${n}.podspec`, import.meta.url), 'utf8');
    assert.match(p, new RegExp(`s\\.name\\s*=\\s*'${n}'`));
    const dir = p.match(/s\.source_files\s*=\s*'([^*]+)\/\*\*/)[1];
    assert.ok(existsSync(new URL(`../../${dir}`, import.meta.url)), dir);
    assert.match(p, /s\.platform\s*=\s*:ios, '15\.0'/);
  }
});

// -------- versao: o lab anda junto com os plugins (1.0.0-rc.6) ------------------------------------------------------------------------
test('os labs e os plugins hibridos tem a mesma versao; o que so aceita numero usa a base sem o sufixo rc', () => {
  const read = (p) => readFileSync(new URL(p, import.meta.url), 'utf8');
  const version = JSON.parse(read('../package.json')).version;
  assert.match(version, /^\d+\.\d+\.\d+-rc\.\d+$/);
  const base = version.split('-')[0];
  assert.equal(JSON.parse(read('./package.json')).version, version);
  assert.equal(JSON.parse(read('../../cordova/package.json')).version, version);
  assert.equal(JSON.parse(read('../../cordova/example/package.json')).version, version);
  assert.equal(JSON.parse(read('./package-lock.json')).packages['..'].version, version);
  assert.match(read('../../cordova/plugin.xml'), new RegExp(`<plugin [^>]*version="${version.replace(/\./g, '\\.')}"`));
  assert.match(read('../../cordova/example/config.xml'), new RegExp(`<widget [^>]*version="${base.replace(/\./g, '\\.')}"`));
  assert.match(read('../../dotnet/Sentomaru.Hybrid.Maui.Lab/Sentomaru.Hybrid.Maui.Lab.csproj'), new RegExp(`<ApplicationDisplayVersion>${base.replace(/\./g, '\\.')}</ApplicationDisplayVersion>`));
  assert.equal(prep.SDK_VERSION, version);
  assert.equal(read('../EbeesSentomaruCapacitor.podspec').match(/s\.version\s*=\s*'([^']+)'/)[1], version);
});

// -------- contrato hybrid-bridge-v1 ------------------------------------------------------------------------------------------------
test('o lab so chama metodos do contrato hybrid-bridge-v1 e a lista dos que ele nao exercita e conhecida', () => {
  const contract = JSON.parse(readFileSync(new URL('../../../contracts/sdk/hybrid-bridge-v1.json', import.meta.url), 'utf8'));
  const names = contract.methods.map((m) => m.name);
  const used = new Set(core.GROUPS.flatMap((g) => g.buttons.flatMap((b) => b.calls)));
  assert.deepEqual([...used].filter((n) => !names.includes(n)), [], 'o lab chama algo que o contrato nao tem');
  // sealed* e reattestIfDue ganharam botoes de "Utilitarios" (decisao do dono, 26/11), fora de E01-E15. `reattest` e chamado pelo evento E15 (fora da tabela de botoes).
  const fromEvents = ['reattest'];
  // Plano 44: a marca de tela e a lista de malware entraram no contrato em 03/12; o lab ainda nao tem botao para elas (sem aparelho neste lote).
  fromEvents.push('markScreen', 'unmarkScreen', 'updateMalwareList');
  assert.deepEqual(names.filter((n) => !used.has(n) && !fromEvents.includes(n)), [], 'metodo do contrato sem botao');
});

// -------- escopo por plataforma -----------------------------------------------------------------------------------------------------
test('B6: o escopo proprio do Capacitor iOS (lab-ios-capacitor) vale no iOS e e recusado num app Android', () => {
  const cap = { ...CONFIG, organization: 'poc-eval', app: 'lab-ios-capacitor', labBase: 'https://exemplos-hml.sentomaru.com.br/ios-capacitor/lab',
    enrollmentUrl: 'https://exemplos-hml.sentomaru.com.br/ios-capacitor/integrity/v1/poc-eval/lab-ios-capacitor/hml/installations' };
  assert.equal(core.validateConfig(cap, 'ios').ok, true);
  assert.equal(core.validateConfig(cap, 'android').ok, false);
  assert.equal(core.validateConfig({ ...cap, labBase: 'https://api.exemplo.test/lab' }, 'android').ok, false); // so pelo app/URL
  assert.equal(core.validateConfig({ ...CONFIG, labBase: core.SCOPES.ios.base + '-capacitor/lab' }, 'android').ok, false); // so pela base
  assert.equal(core.validateConfig({ ...CONFIG, app: 'lab-android-x' }, 'ios').ok, false);
});

test('o app de uma plataforma recusa a configuracao do escopo da outra (lab-android x lab-ios) e aceita a propria e os valores de exemplo', () => {
  const real = (os) => ({ ...CONFIG, organization: core.SCOPES[os].organization, app: core.SCOPES[os].app, labBase: core.SCOPES[os].base,
    enrollmentUrl: `https://api.exemplo.test/v1/${core.SCOPES[os].organization}/${core.SCOPES[os].app}/hml/installations` });
  assert.equal(core.validateConfig(real('ios'), 'ios').ok, true);
  assert.equal(core.validateConfig(real('android'), 'android').ok, true);
  const a = core.validateConfig(real('android'), 'ios');
  assert.equal(a.ok, false);
  assert.match(a.reason, /RECUSADO.*lab-android.*ios/);
  assert.equal(core.validateConfig(real('ios'), 'android').ok, false);
  assert.equal(core.validateConfig({ ...CONFIG, labBase: core.SCOPES.android.base + '/' }, 'ios').ok, false);
  assert.equal(core.validateConfig(CONFIG, 'ios').ok, true); // exemplo (api.hml.example) passa
  assert.equal(core.validateConfig(real('android')).ok, true); // sem plataforma, como antes
  const lines = [];
  const lab = core.createLab({ sdk: fakeSdk().sdk, http: fakeHttp().http, config: real('android'), platform: 'ios', sink: (l) => lines.push(l) });
  assert.equal(lab.configOk(), false);
});

// -------- utilitarios (sealed* e reattestIfDue) --------------------------------------------------------------------------------------
test('utilitarios: ficam fora do roteiro completo e dos eventos E01-E15, com nome e tamanho no log e nunca o conteudo selado', async () => {
  const g = core.GROUPS.find((x) => x.id === 'utilitarios');
  assert.deepEqual(g.buttons.map((b) => b.id), ['sealedConfig', 'sealedLoad', 'sealedStr', 'reattestIfDue']);
  for (const id of g.buttons.map((b) => b.id)) assert.ok(!core.ALL_STEPS.includes(id), id);
  const t = make();
  for (const b of g.buttons) await t.lab.press(b.id);
  await t.lab.flush();
  const text = t.lines.join('\n');
  assert.doesNotMatch(text, /CONTEUDO-SELADO/);
  assert.match(text, /Selado: configurar[^\n]*OK[^\n]*sem fallback em texto simples/);
  assert.match(text, /Selado: bytes[^\n]*OK[^\n]*44 bytes/);
  assert.match(text, /Selado: texto[^\n]*OK[^\n]*texto de 44 caracteres/);
  assert.match(text, /Reatestar se devido[^\n]*OK[^\n]*resultado notNow \(not_due\)/);
  const cfg = t.calls.find((c) => c.name === 'sealedConfigure').arg;
  assert.deepEqual(cfg, { allowPlainFallback: false });
  assert.equal(t.calls.find((c) => c.name === 'sealedLoad').arg, 'lab_sealed');
});

test('utilitarios: a chave do ativo selado vem do lab-config (sealedKey) e a falha do nativo vira linha de erro, nao excecao', async () => {
  const t = make({ config: { ...CONFIG, sealedKey: 'meu_ativo' } });
  await t.lab.press('sealedStr');
  assert.equal(t.calls.find((c) => c.name === 'sealedString').arg, 'meu_ativo');
  const bad = make({ config: { ...CONFIG, environment: 'prod' } });
  await bad.lab.press('sealedLoad');
  assert.ok(!bad.calls.some((c) => c.name === 'sealedLoad'), 'prod: nada chega ao SDK');
});

test('utilitarios pela fachada real: sealedLoad volta de Base64 para bytes e os argumentos seguem o contrato', async () => {
  const calls = [];
  const replies = { sealedLoad: () => 'AQID', sealedString: () => 'abc', reattestIfDue: () => ({ outcome: 'refused', code: 'NotEnrolled', status: 409 }) };
  const facade = createSentomaru({ call: async (method, args) => { calls.push({ method, args }); return replies[method] ? replies[method]() : null; } });
  const lines = [];
  const lab = core.createLab({ sdk: facade, http: fakeHttp().http, config: CONFIG, sink: (l) => lines.push(l) });
  for (const id of ['sealedConfig', 'sealedLoad', 'sealedStr', 'reattestIfDue']) await lab.press(id);
  assert.deepEqual(calls.map((c) => c.method), ['sealedConfigure', 'sealedLoad', 'sealedString', 'reattestIfDue']);
  assert.deepEqual(calls[0].args, { allowPlainFallback: false, plainStringsKey: undefined });
  assert.deepEqual(calls[1].args, { key: 'lab_sealed' });
  assert.match(lines.join('\n'), /3 bytes/);
  assert.match(lines.join('\n'), /resultado refused \(NotEnrolled\)/);
});

test('E08a/E08b imprimem primeiraAdmissao lida do corpo (booleano), ou dizem que nao veio; so o booleano vai ao log', async () => {
  const bodies = [JSON.stringify({ primeiraAdmissao: true, sessionId: SECRETS.sessionId }), JSON.stringify({ resultado: { primeiraAdmissao: false } })];
  let n = 0;
  const posts = [];
  const http = { async post(url, headers, body) {
    posts.push(url);
    if (url === CONFIG.challengeUrl) return { status: 201, text: JSON.stringify({ challengeId: 'c1', challenge: SECRETS.challengeToken, attestationChallenge: SECRETS.attestation, expiresAt: '2026-11-18T13:00:00Z' }) };
    if (url.endsWith('/lab/repetivel')) return { status: 200, text: bodies[n++] };
    return { status: 200, text: '{}' };
  } };
  const t = make({ http });
  await t.lab.press('policy');
  const l8a = t.lines.find((l) => l.includes(' E08a '));
  const l8b = t.lines.find((l) => l.includes(' E08b '));
  assert.match(l8a, /HTTP 200 primeiraAdmissao=true/);
  assert.match(l8b, /HTTP 200 primeiraAdmissao=false/);
  assert.ok(!t.lines.join('\n').includes(SECRETS.sessionId));
  const e09 = t.lines.find((l) => l.includes(' E09 '));
  assert.ok(!/primeiraAdmissao/.test(e09 || ''), 'so o E08 imprime o campo');
});

test('E08 sem o campo ou com corpo que nao e JSON: "ausente-no-corpo" / "corpo-nao-json"', async () => {
  const t = make({ http: fakeHttp().http });
  await t.lab.press('policy');
  assert.match(t.lines.find((l) => l.includes(' E08a ')), /primeiraAdmissao=corpo-nao-json|primeiraAdmissao=ausente-no-corpo/);
});

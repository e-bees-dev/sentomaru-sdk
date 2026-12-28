// Laboratório de eventos (app/lab): tudo o que não precisa de aparelho. O SDK é a fachada real (createSentomaru) sobre um
// módulo nativo falso que anota as chamadas; a rede é um servidor falso que anota as requisições. Prova: botão -> chamada,
// recusa de `prod`, eventos E01 a E15, linhas da fumaça D22, cabeçalho de sinais e log sem valor secreto.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { createSentomaru } from '../src/bridge.ts';
import { buildSignalsHeader } from '../src/signalsHeader.ts';
import { SentomaruError, type NativeSentomaru } from '../src/types.ts';
import { LabRefusal, parseLabConfig, toInitializeOptions, type LabConfig } from '../app/lab/labConfig.ts';
import {
  GROUP_TITLES, LAB_BUTTONS, describeError, LabLog, SMOKE_TAG, LAB_TAG, WRONG_SIGNER, createLab, parseChallenge, scrubSecrets,
  type LabHttpRequest, type LabHttpResponse, type LabPlatform,
} from '../app/lab/labCore.ts';

// Valores que NUNCA podem aparecer no log (o fake os devolve de propósito).
const SECRET_SESSION = 'sess-SECRETSESSIONVALUE0123456789';
const SECRET_SIGNATURE = 'sig1=:SECRETSIGNATUREVALUE0123456789abcdef:';
const SECRET_DIGEST = 'sha-256=:SECRETDIGESTVALUE0123456789abcdef=:';
const SECRET_TOKEN = 'SECRETCHALLENGETOKEN0123456789abcdefXYZ';
const SECRET_ID = '11111111-2222-4333-8444-555555555555';
const SECRET_KEY = 'SECRETKEYIDVALUE0123456789abcdefghijk';
const SECRETS = [SECRET_SESSION, 'SECRETSESSIONVALUE', 'SECRETSIGNATUREVALUE', 'SECRETDIGESTVALUE', SECRET_TOKEN, SECRET_ID, 'SECRETKEYIDVALUE'];

const CONFIG: LabConfig = {
  organization: 'poc-eval', app: 'lab-android', environment: 'hml',
  enrollmentUrl: 'https://lab.example/android/integrity/v1/poc-eval/lab-android/hml/installations',
  allowedHost: 'lab.example', challengeUrl: 'https://lab.example/android/integrity/challenges',
  labBase: 'https://lab.example/android/lab', demoUser: 'lab', operation: 'lab_basica',
  signedUrl: 'https://lab.example/android/lab/basica',
};

type NativeCall = { method: string; args: Record<string, unknown> };

function rig(config: LabConfig = CONFIG, opts: { failEnroll?: { code: string; message: string }; challengeStatus?: number } = {}) {
  const calls: NativeCall[] = [];
  let enrolled = false;
  let n = 0;
  const native: NativeSentomaru = {
    call: async (method, args) => {
      calls.push({ method, args });
      switch (method) {
        case 'initialize': return null;
        case 'state': return enrolled ? 'Enrolled' : 'NotEnrolled';
        case 'reenrollmentReason': return null;
        case 'enroll':
        case 'rotate':
          if (opts.failEnroll) throw opts.failEnroll;
          if (method === 'enroll') enrolled = true;
          return { installationId: SECRET_ID, keyId: SECRET_KEY, sessionId: SECRET_SESSION, hardwareStatus: 'hardware', attestationStatus: 'verified' };
        case 'reset': enrolled = false; return null;
        case 'sign': {
          const host = new URL(args.targetUri as string).host;
          if (host !== 'lab.example') throw { code: 'HostNotAllowed', message: 'host fora da lista' };
          n += 1;
          return {
            Signature: `sig${n}=:SECRETSIGNATUREVALUE0123456789abcdef:`, 'Signature-Input': 'sig1=("@method");created=1',
            'Content-Digest': SECRET_DIGEST, 'x-sentomaru-session': SECRET_SESSION, ...((args.optional as Record<string, string> | undefined) ?? {}),
          };
        }
        case 'collectSignals': return [{ capabilityId: 'os_version', version: '1.0.0', state: 'detected', source: 'client_observed', observedAt: '2026-11-18T12:00:00Z', data: {} }];
        case 'collectSignalsSnapshot':
          return {
            collectedAt: '2026-11-18T12:00:00Z', durationMs: 5,
            observations: [{ capabilityId: 'root_indicated', version: '1.0.0', state: 'not_detected', source: 'client_observed', observedAt: '2026-11-18T12:00:00Z', data: { b: 'x', a: 'y' } }],
          };
        case 'sessionId': return SECRET_SESSION;
        case 'renewSession': return SECRET_SESSION;
        case 'reattestationDue': return false;
        case 'reattest': return { outcome: 'completed', result: {} };
        default: throw { code: 'NotImplemented', message: method };
      }
    },
  };
  const sent: LabHttpRequest[] = [];
  const seen = new Set<string>();
  const http = async (req: LabHttpRequest): Promise<LabHttpResponse> => {
    sent.push(req);
    const reply = (status: number, body: string) => ({ status, body });
    if (req.url.endsWith('/integrity/challenges')) {
      if ((opts.challengeStatus ?? 201) !== 201) return reply(opts.challengeStatus!, '{"code":"indisponivel"}');
      return reply(201, JSON.stringify({ challengeId: SECRET_ID, challenge: SECRET_TOKEN, attestationChallenge: Buffer.alloc(32, 7).toString('base64'), expiresAt: '2026-11-18T23:59:00Z' }));
    }
    const signature = Object.entries(req.headers).find(([k]) => k.toLowerCase() === 'signature')?.[1];
    if (signature === undefined && !req.url.endsWith('/observar')) return reply(401, '{"code":"proof-required"}');
    if (signature !== undefined) {
      if (req.body.includes('ADULTERADO')) return reply(401, '{"code":"invalid-signature"}');
      if (seen.has(`${signature}|${req.body}`)) return reply(401, '{"code":"replay"}');
      seen.add(`${signature}|${req.body}`);
    }
    return reply(200, '{"ok":true}');
  };
  const native_lines: { tag: string; line: string }[] = [];
  const platform: LabPlatform = { os: 'android', log: (tag, line) => { native_lines.push({ tag, line }); } };
  const sdk = createSentomaru(native);
  const lab = createLab({ sdk, config, http, platform, randomHex: (len) => 'a'.repeat(len) });
  const methods = () => calls.map((c) => c.method);
  return { lab, calls, methods, sent, native_lines, lines: () => [...lab.log.all] };
}

const button = (id: string) => LAB_BUTTONS.find((b) => b.id === id)!;
const lastLine = (r: ReturnType<typeof rig>) => r.lines().at(-1)!;

test('configuração: só hml; prod é recusado antes de criar o SDK', async () => {
  const base = { ...CONFIG } as Record<string, unknown>;
  assert.deepEqual(parseLabConfig(JSON.stringify(base)).environment, 'hml');
  assert.throws(() => parseLabConfig({ ...base, environment: 'prod' }), (e: unknown) => e instanceof LabRefusal && /só roda em hml/.test(e.message));
  assert.throws(() => parseLabConfig('não é json'), LabRefusal);
  assert.throws(() => parseLabConfig({ ...base, challengeUrl: 'http://lab.example/c' }), LabRefusal);
  assert.throws(() => parseLabConfig({ ...base, labBase: 'https://outro.example/lab' }), LabRefusal);
  assert.throws(() => parseLabConfig({ ...base, app: '' }), LabRefusal);
  // Mesmo montada à mão, a engine recusa antes de chamar o SDK.
  const r = rig({ ...CONFIG, environment: 'prod' });
  await r.lab.press('initialize');
  assert.deepEqual(r.methods(), []);
  assert.match(r.lines().join('\n'), /RECUSADO/);
  await r.lab.smoke();
  assert.ok(r.native_lines.some((l) => l.tag === SMOKE_TAG && l.line === 'SMOKE rn initialize FAIL LabRefusal'));
  assert.ok(!r.methods().includes('initialize'));
});

test('lab-config.example.json é válido, só hml e só hosts .example; lab-config.json é ignorado pelo Git', () => {
  const example = readFileSync(new URL('../app/lab-config.example.json', import.meta.url), 'utf8');
  const config = parseLabConfig(example);
  assert.equal(config.environment, 'hml');
  assert.equal(config.organization, 'poc-eval');
  for (const url of [config.enrollmentUrl, config.challengeUrl, config.labBase, config.signedUrl]) {
    assert.match(new URL(url).host, /\.example$/);
  }
  assert.match(readFileSync(new URL('../app/.gitignore', import.meta.url), 'utf8'), /^lab-config\.json$/m);
  const init = toInitializeOptions(config);
  assert.match(init.renewalUrl!, /\/sessions$/);
  assert.match(init.reattestationChallengeUrl!, /\/reattestations\/challenges$/);
  assert.match(init.reattestationSubmitUrl!, /\/reattestations$/);
  assert.deepEqual(init.allowedHosts, [config.allowedHost]);
});

test('o desafio é um OBJETO (id, token, expiresAtEpochMs, attestationChallengeB64); texto nunca vale', () => {
  const c = parseChallenge(JSON.stringify({ challengeId: 'id', challenge: 'token', attestationChallenge: 'AQID', expiresAt: '2026-11-18T23:59:00Z' }));
  assert.deepEqual(c, { id: 'id', token: 'token', expiresAtEpochMs: Date.parse('2026-11-18T23:59:00Z'), attestationChallengeB64: 'AQID' });
  assert.throws(() => parseChallenge('"so-uma-string"'));
  assert.throws(() => parseChallenge('{"challengeId":"x"}'));
});

test('os botões da especificação existem, uma vez, nos três grupos', () => {
  assert.equal(new Set(LAB_BUTTONS.map((b) => b.id)).size, LAB_BUTTONS.length);
  assert.deepEqual(new Set(LAB_BUTTONS.map((b) => b.group)), new Set(Object.keys(GROUP_TITLES)));
  for (const id of ['initialize', 'state', 'enroll', 'rotate', 'renew', 'reattestationDue', 'reset', 'runAll', 'runPolicy', 'smoke', 'collectSignals', 'snapshotRasp', 'snapshotWrongSigner', 'signedOk', 'tamper', 'replay', 'burst', 'wrongHost']) {
    assert.ok(button(id), id);
  }
  assert.deepEqual(LAB_BUTTONS.filter((b) => b.composite).map((b) => b.id), ['runAll', 'runPolicy', 'smoke']);
});

test('ciclo de vida: botão -> chamada do SDK (nome e argumentos do contrato)', async () => {
  const r = rig();
  const press = async (id: string) => { r.calls.length = 0; await r.lab.press(id); return r.methods(); };
  assert.deepEqual(await press('initialize'), ['initialize']);
  const init = r.calls[0]!.args;
  assert.equal(init.environment, 'hml');
  assert.deepEqual(init.allowedHosts, ['lab.example']);
  assert.deepEqual(await press('state'), ['state', 'reenrollmentReason']);
  assert.deepEqual(await press('enroll'), ['enroll']);
  // O desafio saiu do POST no challengeUrl com X-Demo-User e chegou ao SDK como objeto.
  const challengeRequest = r.sent.find((s) => s.url.endsWith('/integrity/challenges'))!;
  assert.equal(challengeRequest.headers['X-Demo-User'], 'lab');
  const challenge = r.calls.find((c) => c.method === 'enroll')!.args.challenge as Record<string, unknown>;
  assert.deepEqual(Object.keys(challenge).sort(), ['attestationChallengeB64', 'expiresAtEpochMs', 'id', 'token']);
  assert.equal(typeof challenge.expiresAtEpochMs, 'number');
  assert.deepEqual(await press('rotate'), ['rotate']);
  assert.deepEqual(await press('renew'), ['renewSession']);
  assert.deepEqual(await press('reattestationDue'), ['reattestationDue']);
  assert.deepEqual(await press('reset'), ['reset']);
  const text = r.lines().join('\n');
  assert.match(text, /Inicializar OK/);
  assert.match(text, /Enroll OK campos: installationId,keyId,sessionId,hardwareStatus,attestationStatus/);
  assert.match(text, /Reatestação devida\? OK false/);
});

test('sinais: coletar, snapshot com RASP, snapshot com assinatura trocada (64 zeros)', async () => {
  const r = rig();
  await r.lab.press('collectSignals');
  assert.deepEqual(r.methods(), ['collectSignals']);
  await r.lab.press('snapshotRasp');
  assert.deepEqual(r.calls.at(-1)!.args, { rasp: true, expectedSignerDigests: undefined, session: undefined, screen: undefined, deviceThreat: undefined, nativeHook: undefined, virtualized: undefined });
  await r.lab.press('snapshotWrongSigner');
  assert.deepEqual(r.calls.at(-1)!.args, { rasp: true, expectedSignerDigests: [WRONG_SIGNER], session: undefined, screen: undefined, deviceThreat: undefined, nativeHook: undefined, virtualized: undefined });
  assert.equal(WRONG_SIGNER, '0'.repeat(64));
});

test('assinadas: válido, adulterado, replay, rajada de 20, outro host', async () => {
  const r = rig();
  await r.lab.press('initialize');
  r.calls.length = 0;
  await r.lab.press('signedOk');
  const signCall = r.calls.find((c) => c.method === 'sign')!;
  assert.equal(signCall.args.operation, 'lab_basica');
  assert.equal(signCall.args.targetUri, CONFIG.signedUrl);
  assert.equal(signCall.args.body, Buffer.from('{"lab":"ok"}').toString('base64'));
  const valid = r.sent.at(-1)!;
  assert.equal(valid.body, '{"lab":"ok"}');
  assert.equal(valid.headers['Content-Type'], 'application/json');
  assert.match(lastLine(r), /POST assinado válido HTTP 200/);

  await r.lab.press('tamper');
  const tampered = r.sent.at(-1)!;
  assert.match(tampered.body, /ADULTERADO/);
  assert.equal(tampered.headers.Signature, valid.headers.Signature); // a assinatura antiga
  assert.equal(r.calls.filter((c) => c.method === 'sign').length, 1); // não assinou de novo
  assert.match(lastLine(r), /HTTP 401 \[invalid-signature\]/);

  await r.lab.press('replay');
  assert.equal(r.sent.at(-1)!.body, valid.body);
  assert.match(lastLine(r), /HTTP 401 \[replay\]/);

  await r.lab.press('burst');
  assert.equal(r.calls.filter((c) => c.method === 'sign').length, 21);
  assert.match(lastLine(r), /20 aceitas, 0 recusadas/);

  const before = r.sent.length;
  await r.lab.press('wrongHost');
  assert.equal(r.sent.length, before, 'o SDK recusa antes de assinar: nada sai');
  assert.match(lastLine(r), /ERRO HostNotAllowed/);
});

test('sem POST válido antes, adulterar e repetir avisam em vez de enviar', async () => {
  const r = rig();
  await r.lab.press('tamper');
  await r.lab.press('replay');
  assert.equal(r.sent.length, 0);
  assert.equal(r.lines().length, 2);
});

test('erro do SDK vira uma linha ERRO <código>', async () => {
  const r = rig(CONFIG, { failEnroll: { code: 'KeyInvalidated', message: 'chave invalidada' } });
  await r.lab.press('enroll');
  assert.match(lastLine(r), /Enroll \(desafio\) ERRO KeyInvalidated chave invalidada/);
});

test('eventos E01 a E15: em ordem, inicializando e inscrevendo sozinhos, sinais e id de operação assinados', async () => {
  const r = rig();
  await r.lab.runPolicyEvents();
  const lines = r.lines();
  const order = lines.map((l) => / (E\d\d[ab]?) /.exec(l)?.[1]).filter((x): x is string => x !== undefined);
  assert.deepEqual(order, ['E01', 'E02', 'E03', 'E04', 'E05', 'E06', 'E07', 'E08a', 'E08b', 'E09', 'E10', 'E11', 'E12', 'E13', 'E14', 'E15']);
  assert.deepEqual(r.methods().slice(0, 3), ['initialize', 'state', 'enroll'], 'inicializou e viu que faltava enroll');
  const lineOf = (id: string) => lines.find((l) => l.includes(` ${id} `))!;
  assert.match(lineOf('E01'), /HTTP 401 \[proof-required\]/);
  assert.match(lineOf('E02'), /HTTP 200/);
  assert.match(lineOf('E03'), /HTTP 200/);
  assert.match(lineOf('E09'), /HTTP 401 \[invalid-signature\]/);
  assert.match(lineOf('E10'), /1ª HTTP 200, reenvio HTTP 401 \[replay\]/);
  assert.match(lineOf('E11'), /20 aceitas, 0 recusadas/);
  assert.match(lineOf('E12'), /ERRO HostNotAllowed/);
  assert.match(lineOf('E15'), /OK completed/);

  // Sinais (E04..E07) vão em x-sentomaru-signals, assinado; E03 e E08 sem sinais.
  const signs = r.calls.filter((c) => c.method === 'sign').map((c) => c.args);
  const withSignals = signs.filter((a) => (a.optional as Record<string, string> | undefined)?.['x-sentomaru-signals'] !== undefined);
  assert.deepEqual(withSignals.map((a) => String(a.targetUri).split('/').at(-1)), ['basica', 'basica', 'sensivel', 'transferir']);
  const header = JSON.parse((withSignals[0]!.optional as Record<string, string>)['x-sentomaru-signals']!);
  assert.equal(header.catalogVersion, '1.28.0');
  // E05: assinatura esperada trocada; só ela.
  const snapshots = r.calls.filter((c) => c.method === 'collectSignalsSnapshot').map((c) => c.args.expectedSignerDigests);
  assert.deepEqual(snapshots, [undefined, [WRONG_SIGNER], undefined, undefined]);
  // E08: a mesma operação duas vezes, o mesmo id assinado.
  const ids = signs.map((a) => (a.optional as Record<string, string> | undefined)?.['x-sentomaru-operation-id']).filter((x) => x !== undefined);
  assert.deepEqual(ids, ['lab-aaaaaaaaaaaa', 'lab-aaaaaaaaaaaa']);
  // E14: três resets e três enrolls novos (além do primeiro enroll e da rotação E13).
  assert.equal(r.methods().filter((m) => m === 'reset').length, 3);
  assert.equal(r.methods().filter((m) => m === 'rotate').length, 1);
  assert.match(lines.join('\n'), /== FIM\./);
});

test('as políticas param na primeira falha de ambiente, sem disparar o E01', async () => {
  const refused = rig(CONFIG, { failEnroll: { code: 'ServerRejected:INVALID', message: 'recusado' } });
  await refused.lab.runPolicyEvents();
  assert.match(refused.lines().join('\n'), /ABORTADO falha de ambiente/);
  assert.doesNotMatch(refused.lines().join('\n'), / E01 /);
  assert.equal(refused.sent.filter((s) => !s.url.endsWith('/integrity/challenges')).length, 0);

  const down = rig(CONFIG, { challengeStatus: 503 });
  await down.lab.runPolicyEvents();
  assert.match(down.lines().join('\n'), /ABORTADO[\s\S]*desafio HTTP 503/);
});

test('o resumo do roteiro so diz OK sem passo em ERRO, lista os passos em ERRO e conta os N/A', async () => {
  const bom = rig();
  await bom.lab.runAll();
  assert.match(bom.lines().at(-1)!, /ROTEIRO COMPLETO OK N\/A=\d+$/);
  const ruim = rig(CONFIG, { failEnroll: { code: 'ServerRejected:INVALID', message: 'recusado' } });
  await ruim.lab.runAll();
  assert.match(ruim.lines().at(-1)!, /ROTEIRO COMPLETO ERRO passos em ERRO: .*Enroll.*N\/A=\d+$/);
});

test('roteiro completo e disparo sem toque (labauto, labpolicy)', async () => {
  const all = rig();
  await all.lab.runAll();
  assert.deepEqual(all.methods().filter((m) => ['initialize', 'enroll', 'renewSession', 'rotate'].includes(m)), ['initialize', 'enroll', 'renewSession', 'rotate']);
  assert.match(all.lines().at(-1)!, /ROTEIRO COMPLETO OK N\/A=\d+$/);

  const auto = rig();
  await auto.lab.runLaunch({ auto: true, policy: false });
  assert.match(auto.lines().join('\n'), /ROTEIRO COMPLETO/);
  assert.doesNotMatch(auto.lines().join('\n'), / E01 /);
  const policy = rig();
  await policy.lab.runLaunch({ auto: false, policy: true });
  assert.match(policy.lines().join('\n'), /ROTEIRO COMPLETO[\s\S]* E15 /);
  const none = rig();
  await none.lab.runLaunch({ auto: false, policy: false });
  assert.equal(none.lines().length, 0);
});

test('fumaça D22: linhas do protocolo com a tag SentomaruSmoke, só método e resultado', async () => {
  const r = rig();
  await r.lab.smoke();
  const smoke = r.native_lines.filter((l) => l.tag === SMOKE_TAG).map((l) => l.line);
  assert.deepEqual(smoke, [
    'SMOKE rn initialize OK', 'SMOKE rn state OK', 'SMOKE rn collectSignals OK', 'SMOKE rn collectSignalsSnapshot OK',
    'SMOKE rn sessionId OK', 'SMOKE rn DONE',
  ]);
  assert.deepEqual(r.methods(), ['initialize', 'state', 'collectSignals', 'collectSignalsSnapshot', 'sessionId']);
  assert.equal(r.sent.length, 0, 'offline: nenhuma rede');
  for (const line of smoke) assert.match(line, /^SMOKE rn (\w+ (OK|FAIL)( \w+)?|DONE)$/);
});

test('a9-d22-hibridos.sh avaliar rn e flutter leem as linhas do lab (PASS) e o script lista flutter', async () => {
  const { execFileSync } = await import('node:child_process');
  const { mkdtempSync, writeFileSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const r = rig();
  await r.lab.smoke();
  const dir = mkdtempSync(join(tmpdir(), 'd22-'));
  const file = join(dir, 'logcat.txt');
  writeFileSync(file, r.native_lines.filter((l) => l.tag === SMOKE_TAG).map((l) => `${SMOKE_TAG}: ${l.line}`).join('\n') + '\n');
  const script = new URL('../../../ops/devices/a9-d22-hibridos.sh', import.meta.url).pathname;
  assert.match(execFileSync('bash', [script, 'avaliar', 'rn', file], { encoding: 'utf8' }), /D22 rn PASS/);
  assert.match(execFileSync('bash', [script, 'plano'], { encoding: 'utf8' }), /\[flutter\]/);
});

test('o log nunca leva valor secreto: sessionId, chave, assinatura, resumo, token, id de desafio', async () => {
  const r = rig();
  await r.lab.runAll();
  await r.lab.runPolicyEvents();
  await r.lab.smoke();
  // Exceção cujo texto traz valores secretos: o log nunca os repete.
  const leaky = rig(CONFIG, { failEnroll: { code: 'Unknown', message: `falha ${SECRET_SESSION} ${SECRET_SIGNATURE} ${SECRET_DIGEST} token=${SECRET_TOKEN} id=${SECRET_ID} key=${SECRET_KEY}` } });
  await leaky.lab.press('enroll');
  for (const run of [r, leaky]) {
    const everything = [...run.lines(), ...run.native_lines.map((l) => `${l.tag} ${l.line}`)].join('\n');
    for (const secret of SECRETS) assert.ok(!everything.includes(secret), `vazou: ${secret}`);
    assert.ok(run.native_lines.every((l) => l.tag === LAB_TAG || l.tag === SMOKE_TAG));
  }
  assert.match(leaky.lines().join('\n'), /\[omitido\]/);
  // Cada linha do log da tela também foi ao log do aparelho (e dali ao lab.log).
  assert.equal(r.native_lines.filter((l) => l.tag === LAB_TAG).length, r.lines().length);
});

test('scrubSecrets troca a forma do segredo e deixa nomes e códigos', () => {
  assert.doesNotMatch(scrubSecrets('Signature: sig1=:AAAAAAAAAAAAAAAA:'), /AAAA/);
  assert.match(scrubSecrets(`sid ${SECRET_ID}`), /\[omitido\]/);
  assert.match(scrubSecrets('jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.abcDEF123'), /\[omitido\]/);
  assert.match(scrubSecrets('sessão sess-abcdef123456'), /\[omitido\]/);
  assert.match(scrubSecrets('token QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo='), /\[omitido\]/);
  const ok = 'E05 assinatura do app trocada HTTP 403 [APP_SIGNING_DIGEST_MISMATCH] collectSignalsSnapshot reattestationChallengeUrl app_signing_digest';
  assert.equal(scrubSecrets(ok), ok);
});

test('a tela mostra só as últimas 40 linhas; o log do aparelho recebe todas', () => {
  const sent: string[] = [];
  const log = new LabLog({ os: 'android', log: (_tag, line) => { sent.push(line); } });
  for (let i = 0; i < 55; i++) log.line(`linha ${i} OK`);
  assert.equal(log.visible.length, 40);
  assert.match(log.visible[0]!, /linha 15 OK$/);
  assert.equal(log.all.length, 55);
  assert.equal(sent.length, 55);
});

// ---------------------------------------------------------------------------------------------------------------------
// Contratos, sem rede (rc.1): formato do evento de sinais, campos do contrato de treino que não podem sair, versões.
// ---------------------------------------------------------------------------------------------------------------------
const REPO = new URL('../../../', import.meta.url);
const readJson = (rel: string) => JSON.parse(readFileSync(new URL(rel, REPO), 'utf8'));

/** Validador mínimo do que `signals-observation-schema-v1.json` usa (type, required, properties, additionalProperties, items, enum, pattern, minimum, format date-time). */
function validate(schema: any, value: unknown, path = '$'): string[] {
  const errors: string[] = [];
  const t = schema.type;
  if (t === 'object') {
    if (typeof value !== 'object' || value === null || Array.isArray(value)) return [`${path}: não é objeto`];
    const obj = value as Record<string, unknown>;
    for (const k of schema.required ?? []) if (!(k in obj)) errors.push(`${path}.${k}: ausente`);
    for (const [k, v] of Object.entries(obj)) {
      if (schema.properties?.[k]) errors.push(...validate(schema.properties[k], v, `${path}.${k}`));
      else if (schema.additionalProperties === false) errors.push(`${path}.${k}: campo fora do contrato`);
      else if (typeof schema.additionalProperties === 'object') errors.push(...validate(schema.additionalProperties, v, `${path}.${k}`));
    }
  } else if (t === 'array') {
    if (!Array.isArray(value)) return [`${path}: não é lista`];
    value.forEach((v, i) => errors.push(...validate(schema.items, v, `${path}[${i}]`)));
  } else if (t === 'string') {
    if (typeof value !== 'string') return [`${path}: não é texto`];
    if (schema.pattern && !new RegExp(schema.pattern).test(value)) errors.push(`${path}: fora do padrão`);
    if (schema.enum && !schema.enum.includes(value)) errors.push(`${path}: fora do conjunto`);
    if (schema.format === 'date-time' && !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)$/.test(value)) errors.push(`${path}: não é date-time`);
  } else if (t === 'integer') {
    if (!Number.isInteger(value)) return [`${path}: não é inteiro`];
    if (schema.minimum !== undefined && (value as number) < schema.minimum) errors.push(`${path}: abaixo do mínimo`);
  }
  return errors;
}

const camel = (s: string) => s.replace(/_([a-z])/g, (_m, c: string) => c.toUpperCase());

test('rc.1, formato do evento: o x-sentomaru-signals do lab valida contra signals-observation-schema-v1 e o catálogo', async () => {
  const schema = readJson('contracts/sdk/signals-observation-schema-v1.json');
  const catalog = readJson('contracts/sdk/signals-catalog-v1.json');
  // O que o lab realmente envia no roteiro.
  const r = rig();
  await r.lab.runAll();
  await r.lab.runPolicyEvents();
  const headers = r.sent.map((s) => Object.entries(s.headers).find(([k]) => k.toLowerCase() === 'x-sentomaru-signals')?.[1]).filter((h): h is string => h !== undefined);
  assert.ok(headers.length >= 1, 'o roteiro envia sinais assinados');
  for (const h of headers) {
    assert.deepEqual(validate(schema, JSON.parse(h)), []);
    assert.equal(JSON.parse(h).catalogVersion, catalog.version);
  }
  // Todas as capacidades do catálogo, cada uma em cada estado que ela suporta, com o `source` e a `version` do catálogo.
  const observations = catalog.capabilities.flatMap((c: any) => c.supportedStates.map((st: string) => ({
    capabilityId: c.capabilityId, version: c.version, state: st, source: c.source, observedAt: '2026-11-18T12:00:00Z', data: { k: 'v' },
  })));
  for (const o of observations) {
    const header = buildSignalsHeader({ collectedAt: '2026-11-18T12:00:00Z', durationMs: 1, observations: [o] });
    assert.deepEqual(validate(schema, JSON.parse(header)), [], `${o.capabilityId}/${o.state}`);
  }
  assert.ok(observations.length >= catalog.capabilities.length);
});

test('rc.1, contrato de treino: nada que o servidor deriva e o export descarta sai do lab (attested_version_code incluído)', async () => {
  const training = readJson('contracts/ml/training-event-schema-v2.json');
  const byName = new Map<string, Array<{ origin: string; exp: string }>>();
  for (const t of training.tables) for (const c of t.columns) byName.set(c.name, [...(byName.get(c.name) ?? []), { origin: c.origin, exp: c.export }]);
  // Coluna que só existe como "drop" e de origem servidor (API): o cliente nunca a produz.
  const forbidden = [...byName.entries()]
    .filter(([name, uses]) => name !== 'id' && uses.every((u) => u.exp === 'drop' && u.origin.startsWith('server (API')))
    .map(([name]) => name);
  assert.ok(forbidden.includes('attested_version_code'), 'attested_version_code é drop e derivado pelo servidor');
  const names = new Set(forbidden.flatMap((n) => [n, camel(n), n.replace(/_/g, '-')]));
  const r = rig();
  await r.lab.runAll();
  await r.lab.runPolicyEvents();
  await r.lab.smoke();
  const keysOf = (v: unknown, out: string[] = []): string[] => {
    if (Array.isArray(v)) v.forEach((x) => keysOf(x, out));
    else if (v && typeof v === 'object') for (const [k, x] of Object.entries(v)) { out.push(k); keysOf(x, out); }
    return out;
  };
  for (const req of r.sent) {
    const sentKeys = [...Object.keys(req.headers), ...(req.body.startsWith('{') ? keysOf(JSON.parse(req.body)) : [])];
    const signals = Object.entries(req.headers).find(([k]) => k.toLowerCase() === 'x-sentomaru-signals')?.[1];
    if (signals) sentKeys.push(...keysOf(JSON.parse(signals)));
    for (const k of sentKeys) assert.ok(!names.has(k), `o lab enviou ${k}`);
  }
  const everything = [...r.lab.log.all, ...r.native_lines.map((l) => l.line)].join('\n');
  for (const n of names) assert.ok(!everything.includes(n), `o log mostra ${n}`);
  // A chamada de sinais não pede nem repassa versão de build: o código de versão atestado é do servidor.
  for (const c of r.calls) assert.ok(!('attestedVersionCode' in c.args) && !('versionCode' in c.args), c.method);
});

test('rc.3, versões: facade, módulo Android do RN e app do lab em 1.0.0-rc.6, pacote sem private', () => {
  const pkg = readJson('sdk/react-native/package.json');
  assert.equal(pkg.version, '1.0.0-rc.6');
  const gradle = readFileSync(new URL('sdk/react-native/app/android/app/build.gradle', REPO), 'utf8');
  const coords = [...gradle.matchAll(/br\.com\.ebees\.sentomaru:([a-z-]+):([^"]+)"/g)];
  assert.ok(coords.length >= 4, 'o app depende dos módulos Android do SDK');
  for (const [, name, version] of coords) assert.equal(version, '1.0.0-rc.6', name);
  const lock = readFileSync(new URL('sdk/react-native/app/android/app/gradle.lockfile', REPO), 'utf8');
  for (const [, name] of coords) assert.match(lock, new RegExp(`br\\.com\\.ebees\\.sentomaru:${name}:1\\.0\\.0-rc\\.6`), name);
  // #749 (dono, 15/12/2026): `private: true` saiu; nada publicado ainda, o que segura é o workflow (chave, Environment, NPM_TOKEN).
  assert.equal(pkg.private, undefined, 'publicável, sem private');
  assert.deepEqual(pkg.publishConfig, { access: 'public', provenance: false });
});

// L18 (28/11): o lab imprime o motivo do 422 hardware-not-proven (token limitado), e nada muda sem o token (servidor antigo).
test('describeError imprime attestation-reason e server-code de um enroll recusado, e so o antigo sem o token', () => {
  const novo = new SentomaruError('ServerRejected:INVALID', 'ServerRejected:INVALID attestation-reason=app_id_mismatch server-code=hardware-not-proven');
  assert.equal(describeError(novo), 'ERRO ServerRejected:INVALID ServerRejected:INVALID attestation-reason=app_id_mismatch server-code=hardware-not-proven');
  const antigo = new SentomaruError('ServerRejected:INVALID', 'ServerRejected:INVALID server-code=hardware-not-proven');
  assert.equal(describeError(antigo), 'ERRO ServerRejected:INVALID ServerRejected:INVALID server-code=hardware-not-proven');
  assert.ok(!describeError(antigo).includes('attestation-reason'));
});

test('expectedSignerDigest do lab-config: valida o formato e vai nos sinais assinados; E05 continua trocando', async () => {
  const digest = 'ab'.repeat(32);
  assert.equal(parseLabConfig(CONFIG).expectedSignerDigest, undefined);
  assert.equal(parseLabConfig({ ...CONFIG, expectedSignerDigest: digest }).expectedSignerDigest, digest);
  assert.throws(() => parseLabConfig({ ...CONFIG, expectedSignerDigest: 'não-é-hex' }), LabRefusal);
  const r = rig({ ...CONFIG, expectedSignerDigest: digest });
  await r.lab.runPolicyEvents();
  const snapshots = r.calls.filter((c) => c.method === 'collectSignalsSnapshot').map((c) => c.args.expectedSignerDigests);
  assert.deepEqual(snapshots, [[digest], [WRONG_SIGNER], [digest], [digest]]);
});

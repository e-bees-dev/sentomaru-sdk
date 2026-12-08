// Camadas B (decisão), C (configuração), E (@target-uri e negativos) e a ligação de token: dados neutros em
// contracts/sdk/server-adapter-vectors-v1.json, os mesmos que os demais portes devem ler.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createNotices, decide } from '../src/pipeline.js';
import { buildTargetUri } from '../src/extract.js';
import { computeTokenBinding } from '../src/binding.js';
import { SentomaruConfigError } from '../src/errors.js';
import { SERVER_ADAPTER_VECTORS, neutralRequest, normalizeConfig, readJson, recordingLogger } from './helpers.js';

const vectors = readJson(SERVER_ADAPTER_VECTORS);

function configFrom(overrides = {}, logger = recordingLogger()) {
  const { bypassValidation, challengeHandler, ...rest } = overrides;
  const handlers = {
    proceed: async () => 'proceed',
    refuse: async () => 'refuse',
    throw: async () => { throw new Error('hook boom'); },
  };
  const config = normalizeConfig({
    ...vectors.base,
    ...rest,
    ...(challengeHandler ? { challengeHandler: handlers[challengeHandler] } : {}),
    logger,
  });
  return bypassValidation ? Object.freeze({ ...config, ...bypassValidation }) : config;
}

test('B: tabela de decisão (resposta do Sentomaru -> status e corpo)', async (t) => {
  for (const v of vectors.decisions) {
    await t.test(v.id, async () => {
      const logger = recordingLogger();
      const config = configFrom(v.config, logger);
      const calls = [];
      const client = v.evaluate === undefined ? null : {
        async evaluate(payload) {
          calls.push(payload);
          if (v.evaluate.throws) throw new Error('network boom');
          return v.evaluate;
        },
      };
      const request = neutralRequest(v.request);
      const decision = await decide(
        { config, client: client ?? { async evaluate() { throw new Error('must not be called'); } }, notices: createNotices(), request, principal: v.principal ?? undefined },
        v.route,
      );
      assert.equal(decision.kind, v.expect.kind);
      if (v.expect.kind === 'proceed') assert.equal(decision.reason, v.expect.reason);
      else {
        assert.equal(decision.statusCode, v.expect.status);
        assert.deepEqual(decision.error, v.expect.error);
      }
      if (v.expect.evaluationHas) assert.ok(decision.evaluation[v.expect.evaluationHas], 'o recibo segue como campo opaco');
      // Nunca vazam: Authorization, Cookie, token de workload, sujeito.
      const everything = logger.lines.join('\n') + JSON.stringify(calls);
      for (const secret of ['user-secret-token', 'session=secret', vectors.base.workloadToken]) {
        assert.ok(!everything.includes(secret), `vazou ${secret}`);
      }
      assert.ok(!logger.lines.join('\n').includes('user-1'), 'o sujeito não vai a log');
      // Sentomaru só é chamado quando há o que avaliar, e no máximo uma vez.
      assert.ok(calls.length <= 1);
      for (const call of calls) {
        assert.equal(call.operation, v.route.operation, 'a operação é a da rota');
        assert.deepEqual(Object.keys(call.request).sort(), ['body', 'headers', 'method', 'uri']);
        assert.ok(!('authorization' in call.request.headers) && !('cookie' in call.request.headers));
      }
    });
  }
});

test('B: erros e recusas sem prova, sem chamador ou sem corpo nunca chamam o Sentomaru', async () => {
  for (const id of ['proof-absent', 'proof-only-signature', 'proof-blank', 'no-principal', 'principal-reserved-anonymous', 'evaluation-forward-format', 'evaluation-body-limit']) {
    const v = vectors.decisions.find((d) => d.id === id);
    let called = false;
    await decide(
      { config: configFrom(v.config), client: { async evaluate() { called = true; return { ok: true, value: {} }; } }, request: neutralRequest(v.request), principal: v.principal ?? undefined },
      v.route,
    );
    assert.equal(called, false, id);
  }
});

test('B: sem cliente configurado a operação protegida é 503 integrity-unavailable', async () => {
  const decision = await decide({ config: configFrom(), client: null, request: neutralRequest(), principal: { sub: 'u', tenant: 't' } }, { operation: 'submit' });
  assert.equal(decision.statusCode, 503);
  assert.equal(decision.error.code, 'integrity-unavailable');
});

test('B: sinais, ligação de token e escopo seguem na chamada de avaliação', async () => {
  const sent = [];
  const config = configFrom({ tokenBindingIdpIssuer: 'https://idp.example' });
  await decide({
    config,
    client: { async evaluate(p) { sent.push(p); return { ok: true, value: { proofStatus: 'valid', policyStatus: 'e', recommendedAction: 'allow' } }; } },
    request: neutralRequest({ headers: [['X-Sentomaru-Signals', '{"a":1}'], ['X-Sentomaru-Signals', '{"a":2}'], ['X-Sentomaru-Operation', 'ignored-header']] }),
    principal: { sub: 'user-1', tenant: 'tenant-1', sid: 'sid-1' },
  }, { operation: 'submit' });
  assert.equal(sent.length, 1);
  assert.equal(sent[0].externalTokenBindingHash, computeTokenBinding('org-a', 'app-a', 'https://idp.example', 'user-1', 'sid-1'));
  assert.deepEqual(sent[0].context, { subject: 'user-1', tenant: 'tenant-1' });
  assert.ok(!('x-sentomaru-signals' in sent[0].request.headers), 'dois valores de sinais são descartados');
  assert.equal(sent[0].operation, 'submit', 'a operação vem da rota, não do cabeçalho');
});

test('B: ligação de token ausente quando o IdP não está configurado ou faltam claims', async () => {
  for (const [issuer, principal] of [[undefined, { sub: 'u', tenant: 't', sid: 's' }], ['https://idp.example', { sub: 'u', tenant: 't' }]]) {
    const sent = [];
    await decide({
      config: configFrom({ tokenBindingIdpIssuer: issuer }),
      client: { async evaluate(p) { sent.push(p); return { ok: true, value: { proofStatus: 'valid', policyStatus: 'e', recommendedAction: 'allow' } }; } },
      request: neutralRequest(), principal,
    }, { operation: 'submit' });
    assert.ok(!('externalTokenBindingHash' in sent[0]));
  }
});

test('B: o gancho de step_up recebe o contexto sem a requisição crua assinada de outra rota e é chamado uma vez', async () => {
  let calls = 0;
  const config = configFrom({ challengeHandler: 'proceed' });
  const wrapped = Object.freeze({ ...config, challengeHandler: async (ctx) => { calls += 1; assert.equal(ctx.operation, 'submit'); assert.deepEqual(ctx.reasonCodes, ['r1']); return 'proceed'; } });
  const decision = await decide({
    config: wrapped,
    client: { async evaluate() { return { ok: true, value: { proofStatus: 'valid', policyStatus: 'e', recommendedAction: 'challenge', challengeKind: 'step_up', reasonCodes: ['r1'] } }; } },
    request: neutralRequest(), principal: { sub: 'u', tenant: 't' },
  }, { operation: 'submit' });
  assert.equal(decision.reason, 'step_up_proceeded');
  assert.equal(calls, 1);
});

test('B: a métrica de decisão leva só operação, resultado, status e código', async () => {
  const seen = [];
  const config = Object.freeze({ ...configFrom(), onDecision: (e) => seen.push(e) });
  await decide({ config, client: null, request: neutralRequest({ proof: 'none' }), principal: undefined }, { operation: 'submit' });
  assert.deepEqual(seen, [{ operation: 'submit', outcome: 'refused', status: 503, code: 'integrity-unavailable' }]);
  assert.deepEqual(Object.keys(seen[0]).sort(), ['code', 'operation', 'outcome', 'status']);
});

test('B: métrica local de recusas: sem assinatura é proof-required, seguir não tem código, código desconhecido vira other', async () => {
  const seen = [];
  const config = Object.freeze({ ...configFrom(), onDecision: (e) => seen.push(e) });
  const principal = { sub: 'u-secreto', tenant: 't-secreto' };
  const answering = (result) => ({ async evaluate() { return result; } });
  const neverCalled = { async evaluate() { throw new Error('não deveria avaliar sem prova'); } };

  await decide({ config, client: neverCalled, request: neutralRequest({ proof: 'none' }), principal }, { operation: 'submit' });
  await decide({ config, client: answering({ ok: true, value: { proofStatus: 'valid', policyStatus: 'e', recommendedAction: 'allow' } }),
    request: neutralRequest(), principal }, { operation: 'submit' });
  await decide({ config, client: answering({ ok: false, status: 403, code: 'codigo-novo-do-servidor' }), request: neutralRequest(), principal },
    { operation: 'submit' });
  await decide({ config, client: answering({ ok: true, value: { proofStatus: 'valid', policyStatus: 'e', recommendedAction: 'deny', reasonCodes: ['u-secreto'] } }),
    request: neutralRequest(), principal }, { operation: 'submit' });

  assert.deepEqual(seen, [
    { operation: 'submit', outcome: 'refused', status: 401, code: 'proof-required' },
    { operation: 'submit', outcome: 'verified', status: 200, code: null },
    { operation: 'submit', outcome: 'refused', status: 403, code: 'other' },
    { operation: 'submit', outcome: 'refused', status: 403, code: 'other' },
  ]);
  assert.ok(!JSON.stringify(seen).includes('secreto'));

  const broken = Object.freeze({ ...configFrom(), onDecision: () => { throw new Error('metric'); } });
  const decision = await decide({ config: broken, client: neverCalled, request: neutralRequest({ proof: 'none' }), principal }, { operation: 'submit' });
  assert.equal(decision.statusCode, 401);
  assert.equal(decision.error.code, 'proof-required');
});

test('C: configuração (partida recusada e nenhum caminho abre sozinho)', async (t) => {
  for (const v of vectors.config) {
    await t.test(v.id, () => {
      const input = { ...vectors.base, ...v.input, logger: recordingLogger() };
      if (v.ok) {
        const config = normalizeConfig(input);
        assert.ok(Object.isFrozen(config));
        return;
      }
      assert.throws(() => normalizeConfig(input), (error) => {
        assert.ok(error instanceof SentomaruConfigError);
        assert.ok(error.errors.some((e) => e.includes(v.error)), `${v.error} não está em ${JSON.stringify(error.errors)}`);
        return true;
      });
    });
  }
});

test('C: NODE_ENV não muda nada; o padrão é production', () => {
  const previous = process.env.NODE_ENV;
  process.env.NODE_ENV = 'development';
  try {
    assert.throws(() => normalizeConfig({ ...vectors.base, failOpen: true, logger: recordingLogger() }), SentomaruConfigError);
    assert.equal(normalizeConfig({ ...vectors.base, logger: recordingLogger() }).environment, 'production');
  } finally {
    if (previous === undefined) delete process.env.NODE_ENV; else process.env.NODE_ENV = previous;
  }
});

test('C: o kill switch reconhecido em produção é registrado em Error', () => {
  const logger = recordingLogger();
  normalizeConfig({ ...vectors.base, enabled: false, disabledAcknowledged: true, logger });
  assert.ok(logger.lines.some((l) => l.startsWith('error:') && /DESABILITADO/.test(l)));
});

test('C: todos os erros de uma vez', () => {
  assert.throws(() => normalizeConfig({ environment: 'production', failOpen: true, allowAnonymousContext: true }), (e) => e.errors.length >= 5);
});

test('E: @target-uri', async (t) => {
  for (const v of vectors.targets) {
    await t.test(v.id, () => {
      const config = normalizeConfig({ ...vectors.base, ...(v.config ?? {}), logger: recordingLogger() });
      const rawHeaders = [];
      if (v.request.host) rawHeaders.push('Host', v.request.host);
      for (const [name, value] of Object.entries(v.request.headers ?? {})) {
        for (const item of Array.isArray(value) ? value : [value]) rawHeaders.push(name, item);
      }
      const request = { method: 'POST', url: v.request.url, rawHeaders, remoteAddress: v.request.remoteAddress, encrypted: v.request.encrypted };
      if (v.expect.error) {
        assert.throws(() => buildTargetUri(request, config, v.routeOverride), (e) => e.name === 'ForwardFormatError');
      } else {
        assert.equal(buildTargetUri(request, config, v.routeOverride), v.expect.uri);
      }
    });
  }
});

test('ligação de token (E-06)', () => {
  for (const v of vectors.tokenBinding) {
    assert.equal(computeTokenBinding(v.org, v.app, v.idpIssuer, v.sub, v.tokenIdentifier), v.expect);
  }
});

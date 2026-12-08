import { tokenBindingForPrincipal } from './binding.js';
import { BodyTooLargeError, ForwardFormatError } from './errors.js';
import { buildForwardedMessage, hasProofHeaders } from './extract.js';

export const CHALLENGE_KINDS = Object.freeze({ freshSignals: 'fresh_signals', stepUp: 'step_up', reattest: 'reattest' });
const KIND_TOKEN = /^[a-z][a-z0-9_]{0,31}$/;
const OPERATION = /^[a-z0-9_-]{2,32}$/;
const RESERVED = new Set(['anonymous', 'default']);
const CREDENTIAL_CODES = new Set(['workload-required', 'workload-kind', 'workload-scope']);
/**
 * Códigos de recusa que a métrica de decisão aceita como rótulo: os que este pacote emite e os que o servidor Sentomaru documenta para
 * a avaliação. Qualquer outro (um `reasonCode` de política, um código novo do servidor) vira `other`, para o rótulo continuar fechado.
 */
export const DECISION_CODES = Object.freeze([
  'proof-required', 'proof-invalid', 'caller-context-missing', 'body-limit', 'forward-format', 'integrity-unavailable', 'integrity-error',
  'invalid-response', 'operation-replayed', 'challenge-required', 'policy-denied', 'message-format', 'evaluation-format', 'signals-format',
  'request-format', 'route-format', 'session-unavailable', 'session-expired', 'installation-suspended', 'operation-context',
  'authentication-required', 'replay', 'hardware-not-proven', 'rate-limited', 'internal-error', 'store-unavailable',
]);
const KNOWN_DECISION_CODES = new Set(DECISION_CODES);

/** O código da recusa como rótulo fechado: conhecido, ou `other`. */
export function decisionCode(code) {
  return typeof code === 'string' && KNOWN_DECISION_CODES.has(code) ? code : 'other';
}

/** O tipo de desafio como o servidor mandou, se for um token de tipo (minúsculas, dígitos e '_'); senão null. Nunca derruba um tipo bem formado. */
export function rawChallengeKind(value) {
  return typeof value === 'string' && KIND_TOKEN.test(value) ? value : null;
}

/** Mesma comparação da API: Trim e dobra de compatibilidade Unicode (NFKC), sem distinguir caixa. */
function reserved(value) {
  return RESERVED.has(value.trim().normalize('NFKC').toLowerCase());
}

export function isUsableCaller(subject, tenant) {
  return typeof subject === 'string' && typeof tenant === 'string' && subject.trim() !== '' && tenant.trim() !== '' &&
    !reserved(subject) && !reserved(tenant);
}

function firstClaim(principal, names) {
  for (const name of names) {
    const value = principal?.[name];
    if (typeof value === 'string' && value !== '') return value;
    if (typeof value === 'number') return String(value);
  }
  return '';
}

/** Resolve sujeito e tenant da sessão autenticada pelo consumidor (função `contextResolver` ou claims padrão). */
export function resolveCallerContext(config, principal, request) {
  if (config.contextResolver) {
    const resolved = config.contextResolver(principal, request) ?? {};
    return { subject: resolved.subject ?? '', tenant: resolved.tenant ?? '' };
  }
  return { subject: firstClaim(principal, config.subjectClaims), tenant: firstClaim(principal, config.tenantClaims) };
}

const proceed = (reason, evaluation) => ({ kind: 'proceed', reason, statusCode: 200, error: null, evaluation: evaluation ?? null });
const refuse = (statusCode, error, evaluation) => ({ kind: 'refuse', reason: null, statusCode, error, evaluation: evaluation ?? null });
const refusal = (statusCode, code) => refuse(statusCode, { code });

/** Avisos de processo: o default de política uma vez; a falta de chamador no máximo uma vez por minuto. */
export function createNotices() {
  let defaultPolicyWarned = false;
  let missingCallerAt = Number.NEGATIVE_INFINITY;
  return {
    firstDefaultPolicy() {
      if (defaultPolicyWarned) return false;
      defaultPolicyWarned = true;
      return true;
    },
    missingCallerLogDue(now = Date.now()) {
      if (now - missingCallerAt < 60_000) return false;
      missingCallerAt = now;
      return true;
    },
  };
}

function record(config, operation, decision) {
  if (typeof config.onDecision !== 'function') return decision;
  try {
    const proceeds = decision.kind === 'proceed';
    const outcome = proceeds ? decision.reason : 'refused';
    // Só rótulos fechados: nunca sujeito, tenant, token, caminho ou corpo.
    const code = proceeds ? null : decisionCode(decision.error?.code);
    config.onDecision({ operation, outcome, status: decision.statusCode, code });
  } catch { /* métrica nunca muda a decisão */ }
  return decision;
}

/**
 * A decisão de uma requisição, sem framework: o que o atributo/middleware responde para a mesma requisição. Uma chamada avalia no
 * máximo uma vez (um nonce). O que acontece depois da operação (liberar o id de operação após 5xx) fica com o chamador.
 *
 * `route`: `{ operation, assuranceLevel?: 'zero-trust'|'observe', allowOperationReplay?, publicBaseUrl? }`; a operação vem da rota do
 * consumidor, nunca do cabeçalho assinado. `context`: `{ config, client, notices, request, principal, signal }`.
 */
export async function decide(context, route) {
  const { config, client, request, principal, signal } = context;
  const notices = context.notices ?? createNotices();
  const { logger } = config;
  const operation = route.operation;
  if (typeof operation !== 'string' || !OPERATION.test(operation)) {
    logger.error('Sentomaru: nome de operação inválido na rota (use ^[a-z0-9_-]{2,32}$); recusando.');
    return record(config, 'invalid', refusal(503, 'integrity-unavailable'));
  }
  const finish = (decision) => record(config, operation, decision);

  if (!config.enabled) {
    if (config.development) {
      logger.warn(`Sentomaru desabilitado (development); ${operation} está sem proteção.`);
      return finish(proceed('disabled'));
    }
    if (!config.disabledAcknowledged) {
      logger.error(`Sentomaru enabled=false sem disabledAcknowledged fora de development; recusando ${operation}.`);
      return finish(refusal(503, 'integrity-unavailable'));
    }
    logger.error(`Sentomaru DESABILITADO (chave de emergência reconhecida): ${operation} roda sem verificação.`);
    return finish(proceed('disabled'));
  }

  const hasProof = hasProofHeaders(request);
  const observe = route.assuranceLevel === 'observe';

  if (observe) {
    const observed = await observeOnly(context, route, notices, hasProof);
    return finish({ ...proceed('observe', observed), observation: observed ? observationOf(observed) : null });
  }
  if (!client) {
    logger.error(`Cliente Sentomaru não configurado; recusando a operação protegida ${operation}.`);
    return finish(refusal(503, 'integrity-unavailable'));
  }
  // Prova ausente é sempre 401: failOpen cobre queda do Sentomaru, nunca prova ausente.
  if (!hasProof) return finish(refusal(401, 'proof-required'));

  const caller = callerFor(context, operation, notices);
  if (!caller) return finish(refusal(403, 'caller-context-missing'));

  const result = await evaluateGuarded(context, route, caller);
  if (result === 'body-limit') return finish(refusal(413, 'body-limit'));

  if (!result.ok) {
    if (result.status === 503 && config.failOpen) {
      if (config.development) {
        logger.warn(`Sentomaru indisponível; failOpen (development) deixa ${operation} rodar sem verificação.`);
        return finish(proceed('fail_open'));
      }
      logger.error(`failOpen é ignorado fora de development; recusando ${operation}.`);
    }
    if (CREDENTIAL_CODES.has(result.code)) {
      // Divergência deliberada do adaptador .NET (que repassa o 401/403): a credencial é DESTE backend, e um 401 que chega ao app pode ser
      // lido como "deslogar o usuário". Vira 503 integrity-unavailable com log de erro.
      logger.error(`Sentomaru recusou a credencial de workload deste backend (${result.code}); ${operation} responde 503.`);
      return finish(refusal(503, 'integrity-unavailable'));
    }
    return finish(refuse(result.status > 0 ? result.status : 403, { code: result.code ?? 'integrity-error', ...(result.attestationReason ? { attestationReason: result.attestationReason } : {}) }));
  }

  const evaluation = result.value;
  if (evaluation.policySource === 'default' && notices.firstDefaultPolicy()) {
    logger.warn('Sentomaru: nenhuma política publicada para este escopo; vale a política padrão embutida (aviso uma vez por processo).');
  }
  const operationId = typeof evaluation.operationId === 'string' ? evaluation.operationId : null;
  const firstAdmission = typeof evaluation.firstAdmission === 'boolean' ? evaluation.firstAdmission : null;
  const extra = { operationId, firstAdmission, observation: observationOf(evaluation) };
  const withExtra = (d) => Object.assign(d, extra);

  switch (evaluation.recommendedAction) {
    case 'allow':
    case 'shadow':
      if (firstAdmission === false && !route.allowOperationReplay) {
        logger.info(`Sentomaru: ${operation} repetiu um id de operação já admitido; não roda de novo.`);
        return finish(withExtra(refuse(409, { code: 'operation-replayed' }, evaluation)));
      }
      if (evaluation.recommendedAction === 'shadow') logger.info(`Sentomaru shadow para ${operation}: ${evaluation.policyStatus}`);
      return finish(withExtra(proceed('verified', evaluation)));
    case 'challenge': {
      const kind = rawChallengeKind(evaluation.challengeKind);
      if (route.useChallengeHandler !== false && kind === CHALLENGE_KINDS.stepUp &&
          await stepUpProceeds(context, operation, evaluation)) {
        logger.info(`Sentomaru step_up para ${operation}: o gancho do consumidor deixou seguir.`);
        return finish(withExtra({ ...proceed('step_up_proceeded', evaluation), stepUpProceeded: true }));
      }
      logger.warn(`Sentomaru exige desafio em ${operation} (tipo ${kind ?? 'nenhum'}).`);
      return finish(withExtra(refuse(401, { code: 'challenge-required', ...(kind ? { challengeKind: kind } : {}) }, evaluation)));
    }
    default: {
      logger.warn(`Sentomaru negou ${operation}. Motivo: ${(Array.isArray(evaluation.reasonCodes) ? evaluation.reasonCodes : []).join(',')}`);
      const first = Array.isArray(evaluation.reasonCodes) && typeof evaluation.reasonCodes[0] === 'string' ? evaluation.reasonCodes[0] : 'policy-denied';
      return finish(withExtra(refuse(403, { code: first }, evaluation)));
    }
  }
}

function observationOf(evaluation) {
  return {
    status: 200,
    action: evaluation.recommendedAction,
    installationId: evaluation.installationId ?? null,
    proofStatus: evaluation.proofStatus ?? null,
    challengeKind: evaluation.recommendedAction === 'challenge' ? rawChallengeKind(evaluation.challengeKind) : null,
  };
}

function callerFor(context, operation, notices) {
  const { config, request, principal } = context;
  const caller = resolveCallerContext(config, principal, request);
  if (isUsableCaller(caller.subject, caller.tenant)) return caller;
  if (config.development && config.allowAnonymousContext) {
    config.logger.warn(`Sentomaru: sem contexto de chamador em ${operation}; allowAnonymousContext (development) usa placeholders.`);
    return {
      subject: caller.subject.trim() === '' ? 'development-anonymous' : caller.subject,
      tenant: caller.tenant.trim() === '' ? 'development-default' : caller.tenant,
    };
  }
  if (notices.missingCallerLogDue()) {
    config.logger.error(`Sentomaru: sem sujeito/tenant da sessão autenticada em ${operation} (caller-context-missing; no máximo uma vez por minuto). ` +
      'Autentique a rota ou configure contextResolver para ler suas claims.');
  }
  return null;
}

async function evaluateGuarded(context, route, caller) {
  const { config, client, request, principal, signal } = context;
  let message;
  try {
    message = buildForwardedMessage(request, config, route.publicBaseUrl);
  } catch (error) {
    if (error instanceof BodyTooLargeError) return 'body-limit';
    if (error instanceof ForwardFormatError) return { ok: false, status: 400, code: 'forward-format' };
    config.logger.warn(`Sentomaru: falha ao montar o envelope em ${route.operation}: ${error?.name ?? 'Error'}.`);
    return { ok: false, status: 503, code: 'integrity-unavailable' };
  }
  try {
    const hash = tokenBindingForPrincipal(config, principal);
    return await client.evaluate({
      operation: route.operation,
      request: message,
      context: { subject: caller.subject, tenant: caller.tenant },
      ...(hash ? { externalTokenBindingHash: hash } : {}),
    }, signal);
  } catch (error) {
    if (signal?.aborted) throw error;
    config.logger.warn(`Sentomaru: a avaliação de ${route.operation} falhou: ${error?.name ?? 'Error'}.`);
    return { ok: false, status: 503, code: 'integrity-unavailable' };
  }
}

/** Observe nunca bloqueia: avalia se há prova, só registra o veredito. */
async function observeOnly(context, route, notices, hasProof) {
  const { config, client } = context;
  if (!hasProof || !client) {
    config.logger.warn(`Sentomaru Observe (sem proteção): ${route.operation} rodou sem prova verificável.`);
    return null;
  }
  const caller = callerFor(context, route.operation, notices);
  if (!caller) return null;
  const result = await evaluateGuarded(context, route, caller);
  if (result === 'body-limit' || !result.ok) {
    config.logger.info(`Sentomaru Observe (sem proteção): ${route.operation} sem veredito (${result === 'body-limit' ? 'body-limit' : result.code}).`);
    return null;
  }
  config.logger.info(`Sentomaru Observe (sem proteção): ${route.operation} veredito ${result.value.recommendedAction}.`);
  return result.value;
}

/**
 * Só `true` quando há um `challengeHandler` e ele responde 'proceed'. Uma requisição com id de operação assinado nunca consulta o
 * gancho: o Sentomaru não admite um desafio, e nada manteria a operação com efeito único. Gancho que lança recusa.
 */
async function stepUpProceeds(context, operation, evaluation) {
  const { config, request, principal, signal } = context;
  if (typeof config.challengeHandler !== 'function') return false;
  if (typeof evaluation.operationId === 'string') {
    config.logger.warn(`Sentomaru step_up para ${operation} traz id de operação assinado; o gancho não é chamado.`);
    return false;
  }
  try {
    const answer = await config.challengeHandler({
      operation,
      kind: CHALLENGE_KINDS.stepUp,
      reasonCodes: Array.isArray(evaluation.reasonCodes) ? [...evaluation.reasonCodes] : [],
      request,
      principal,
    });
    return answer === 'proceed';
  } catch (error) {
    if (signal?.aborted) throw error;
    config.logger.warn(`Sentomaru step_up: o gancho falhou em ${operation}: ${error?.name ?? 'Error'}; recusando.`);
    return false;
  }
}

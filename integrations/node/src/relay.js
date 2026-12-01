import { BodyTooLargeError, ForwardFormatError, MissingRawBodyError } from './errors.js';
import { buildForwardedMessage } from './extract.js';
import { isUsableCaller, resolveCallerContext } from './pipeline.js';

const CODE_SHAPE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
// 403 que a requisição do app causou (e o app precisa ver); qualquer outro 401/403 é a credencial deste backend.
const SESSION_REFUSALS = new Set(['session-unavailable', 'session-expired', 'operation-context', 'enrollment-context', 'installation-suspended']);

const body = (status, error) => ({ status, body: error, headers: {} });

/**
 * Mapa de erros do repasse (inscrição, renovação, desafio): 2xx devolve o valor tipado; 400/409/413/422/429 com o código (o problema é
 * a requisição do app); 401 só `proof-invalid`/`challenge-invalid`; 403 só as recusas de sessão; qualquer outro 4xx é credencial,
 * escopo ou direito DESTE backend (502 `sentomaru-integration-error`: nunca chega ao app, que pode ler um 401 como "deslogar");
 * 5xx ou Sentomaru fora é 503 `sentomaru-unavailable`. O 429 leva o Retry-After do Sentomaru.
 */
export function answer(result, what, successStatus, logger) {
  if (result.ok) return { status: result.status >= 200 && result.status < 300 ? result.status : successStatus, body: result.value, headers: {} };
  const status = result.status;
  const code = typeof result.code === 'string' && CODE_SHAPE.test(result.code) ? result.code : 'integrity-error'; // nunca ecoa texto livre
  const forApp = status === 400 || status === 409 || status === 413 || status === 422 || status === 429 ||
    (status === 401 && (code === 'proof-invalid' || code === 'challenge-invalid')) ||
    (status === 403 && SESSION_REFUSALS.has(code));
  if (forApp) {
    const reason = typeof result.attestationReason === 'string' && CODE_SHAPE.test(result.attestationReason) ? result.attestationReason : '-';
    logger.warn(`Sentomaru recusou ${what}: Status=${status}, Code=${code}, AttestationReason=${reason}`);
    const headers = result.retryAfterSeconds ? { 'retry-after': String(result.retryAfterSeconds) } : {};
    return { status, body: { code, ...(reason !== '-' ? { attestationReason: reason } : {}) }, headers };
  }
  if (status >= 400 && status < 500) {
    logger.error(`Sentomaru recusou este backend em ${what} (credencial, escopo ou direito): Status=${status}, Code=${code}`);
    return body(502, { code: 'sentomaru-integration-error' });
  }
  logger.warn(`Sentomaru indisponível em ${what}: Status=${status}, Code=${code}`);
  return body(503, { code: 'sentomaru-unavailable' });
}

/**
 * Rotas que o app chama no backend do consumidor, que repassa ao Sentomaru (inscrição só por envelope). Framework-neutro: cada função
 * recebe a requisição neutra e devolve `{ status, body, headers }`. Kill switch (503 `sentomaru-disabled`) e escopo (404
 * `sentomaru-env-unknown`) valem sem chamar o Sentomaru.
 */
export function createRelay({ config, client }) {
  const { logger } = config;

  function gate(env) {
    if (!config.enabled) return body(503, { code: 'sentomaru-disabled' });
    if (env !== undefined && env !== null && env !== config.env) return body(404, { code: 'sentomaru-env-unknown' });
    return null;
  }

  function envelopeOf(request) {
    try {
      return { message: buildForwardedMessage(request, config) };
    } catch (error) {
      if (error instanceof BodyTooLargeError) return { failure: body(413, { code: 'body-limit' }) };
      if (error instanceof ForwardFormatError) {
        logger.warn('Sentomaru: a requisição do app não pôde ser repassada (malformada).');
        return { failure: body(400, { code: 'forward-format' }) };
      }
      if (error instanceof MissingRawBodyError) {
        logger.error('Sentomaru: o corpo cru não foi capturado; veja a captura em README (captureRawBody).');
        return { failure: body(503, { code: 'sentomaru-unavailable' }) };
      }
      throw error;
    }
  }

  async function forward(request, env, what, successStatus, call) {
    const refused = gate(env);
    if (refused) return refused;
    const { message, failure } = envelopeOf(request);
    if (failure) return failure;
    return answer(await call({ request: message }), what, successStatus, logger);
  }

  return Object.freeze({
    /** Desafio de inscrição para o chamador da sessão do consumidor. 401 sem sessão; 403 `caller-context-missing` sem chamador usável. */
    async issueChallenge(request, { env, principal, signal } = {}) {
      const refused = gate(env);
      if (refused) return refused;
      if (!principal) return body(401, { code: 'authentication-required' });
      const caller = resolveCallerContext(config, principal, request);
      if (!isUsableCaller(caller.subject, caller.tenant)) {
        logger.error('Sentomaru: sem sujeito/tenant da sessão autenticada para o desafio (caller-context-missing).');
        return body(403, { code: 'caller-context-missing' });
      }
      if (typeof config.authorizeCaller !== 'function') {
        logger.error('Sentomaru: authorizeCaller não está configurado; o desafio é recusado.');
        return body(503, { code: 'integrity-unavailable' });
      }
      const denied = await config.authorizeCaller(caller, request);
      if (denied) {
        const status = Number.isInteger(denied.status) && denied.status >= 400 && denied.status < 600 ? denied.status : 403;
        return body(status, denied.body ?? { code: 'caller-not-authorized' });
      }
      let publicKeyPem;
      if (request.body instanceof Uint8Array && request.body.length > 0 && request.body.length <= 65536) {
        try {
          const parsed = JSON.parse(Buffer.from(request.body).toString('utf8'));
          if (typeof parsed?.publicKeyPem === 'string') publicKeyPem = parsed.publicKeyPem;
        } catch { /* corpo sem JSON: desafio sem chave pública */ }
      }
      const result = await client.issueChallenge({ subject: caller.subject, tenant: caller.tenant, ...(publicKeyPem ? { publicKeyPem } : {}) }, signal);
      return answer(result, 'o desafio', 201, logger);
    },
    completeEnrollment: (request, { env, signal } = {}) =>
      forward(request, env, 'a inscrição', 201, (envelope) => client.completeEnrollment(envelope, signal)),
    renewSession: (request, { env, signal } = {}) =>
      forward(request, env, 'a renovação de sessão', 200, (envelope) => client.renewSession(envelope, signal)),
  });
}

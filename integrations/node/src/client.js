import { scopedPath } from './config.js';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const NIL_UUID = '00000000-0000-0000-0000-000000000000';
const MAX_RESPONSE_BYTES = 1024 * 1024;
const isUuid = (v) => typeof v === 'string' && UUID.test(v) && v !== NIL_UUID;
const isText = (v) => typeof v === 'string' && v.trim() !== '';

const ok = (value, status = 200) => ({ ok: true, value, status });
const fail = (status, code, attestationReason, retryAfterSeconds) =>
  ({ ok: false, status, code, attestationReason: attestationReason ?? undefined, retryAfterSeconds });

class TransientError extends Error {}

const STATUS_CODES = { 400: 'request-format', 401: 'workload-required', 403: 'workload-scope', 404: 'route-format', 409: 'replay',
  422: 'hardware-not-proven', 429: 'rate-limited', 503: 'store-unavailable' };

/** Retry-After como segundos (delta ou data HTTP), 1..86400; null quando ausente, passado ou ilegível. */
export function parseRetryAfter(value, now = Date.now()) {
  if (!value) return undefined;
  const text = String(value).trim();
  let seconds;
  if (/^\d+$/.test(text)) seconds = Number(text);
  else {
    const at = Date.parse(text);
    if (Number.isNaN(at)) return undefined;
    seconds = (at - now) / 1000;
  }
  if (!(seconds >= 0)) return undefined;
  return Math.min(86400, Math.max(1, Math.ceil(seconds)));
}

async function readText(response) {
  const declared = Number(response.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > MAX_RESPONSE_BYTES) throw new Error('response too large');
  if (!response.body) return '';
  const reader = response.body.getReader();
  const chunks = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > MAX_RESPONSE_BYTES) {
      await reader.cancel().catch(() => {});
      throw new Error('response too large');
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function parseJson(text) {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

function pick(source, fields) {
  const out = {};
  for (const f of fields) if (source[f] !== undefined) out[f] = source[f];
  return out;
}

const SHAPES = {
  challenge: {
    fields: ['challengeId', 'challenge', 'attestationChallenge', 'expiresAt'],
    valid: (v) => isText(v.challenge) || isText(v.attestationChallenge) || isUuid(v.challengeId),
  },
  enrollment: {
    fields: ['installationId', 'sessionId', 'keyId', 'subject', 'tenant', 'hardwareStatus', 'attestationStatus', 'attestationReason', 'hardwareLevel'],
    valid: (v) => isUuid(v.installationId) && isUuid(v.sessionId) && isUuid(v.keyId) && isText(v.hardwareStatus) &&
      ['notEvaluated', 'verified', 'untrusted'].includes(v.attestationStatus),
  },
  renewal: {
    fields: ['installationId', 'keyId', 'sessionId', 'expiresAt', 'ttlSeconds', 'chainExpiresAt'],
    valid: (v) => isUuid(v.installationId) && isUuid(v.keyId) && isUuid(v.sessionId) && Number.isInteger(v.ttlSeconds) &&
      v.ttlSeconds >= 1 && v.ttlSeconds <= 86400,
  },
};

/**
 * Cliente HTTP do serviço privado do Sentomaru. Nunca fabrica um allow: uma indisponibilidade volta como falha (503) e só o
 * pipeline pode aplicar failOpen (development). Redirecionamentos são recusados: o token de workload nunca segue um Location.
 * Resultado: `{ ok: true, value, status }` ou `{ ok: false, status, code, attestationReason?, retryAfterSeconds? }`.
 */
export function createClient(config) {
  const doFetch = config.fetch ?? globalThis.fetch;
  const log = config.logger;

  async function send(method, endpoint, payload, timeoutMs, signal) {
    const url = new URL(scopedPath(config, endpoint), config.baseAddress);
    const timeout = AbortSignal.timeout(timeoutMs);
    const combined = signal ? AbortSignal.any([signal, timeout]) : timeout;
    const headers = { authorization: `Bearer ${config.workloadToken}`, accept: 'application/json' };
    let body;
    if (payload !== undefined) {
      headers['content-type'] = 'application/json';
      body = JSON.stringify(payload);
    }
    try {
      return await doFetch(url, { method, headers, body, redirect: 'error', signal: combined });
    } catch (error) {
      if (signal?.aborted) throw error; // o chamador cancelou: propaga, como o cancelamento do .NET
      throw new TransientError(error?.name ?? 'Error', { cause: error });
    }
  }

  async function errorOf(response) {
    let code;
    let reason;
    try {
      const parsed = parseJson(await readText(response));
      if (parsed && isText(parsed.code)) {
        code = parsed.code;
        reason = typeof parsed.attestationReason === 'string' ? parsed.attestationReason : undefined;
      }
    } catch { /* corpo ilegível: vale o código do status */ }
    return fail(response.status, code ?? STATUS_CODES[response.status] ?? 'internal-error', reason, parseRetryAfter(response.headers.get('retry-after')));
  }

  /** Executa uma chamada; qualquer exceção vira falha tipada (503 transitória, 500 inesperada), nunca um allow. */
  async function call(what, endpoint, method, payload, timeoutMs, signal, onSuccess) {
    try {
      const response = await send(method, endpoint, payload, timeoutMs, signal);
      if (response.ok) return await onSuccess(response);
      return await errorOf(response);
    } catch (error) {
      if (signal?.aborted && !(error instanceof TransientError)) throw error;
      if (error instanceof TransientError) {
        log.warn(`Sentomaru indisponível em ${what}: ${error.message}`);
        return fail(503, 'store-unavailable');
      }
      log.error(`Erro inesperado em ${what}: ${error?.name ?? 'Error'}`);
      return fail(500, 'internal-error');
    }
  }

  const shaped = (shape, what) => async (response) => {
    const parsed = parseJson(await readText(response));
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed) || !SHAPES[shape].valid(parsed)) {
      log.error(`Resposta inválida do Sentomaru em ${what} (campos ausentes ou fora do contrato).`);
      return fail(502, 'invalid-response');
    }
    return ok(pick(parsed, SHAPES[shape].fields), response.status);
  };

  return Object.freeze({
    async evaluate(request, signal) {
      return call('evaluations', 'evaluations', 'POST', request, config.timeoutMs, signal, async (response) => {
        const parsed = parseJson(await readText(response));
        if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed) ||
            !isText(parsed.proofStatus) || !isText(parsed.policyStatus) || !isText(parsed.recommendedAction)) {
          return fail(500, 'internal-error');
        }
        return ok(parsed, response.status);
      });
    },
    issueChallenge(request, signal) {
      return call('challenges', 'challenges', 'POST', request, config.timeoutMs, signal, shaped('challenge', 'challenges'));
    },
    completeEnrollment(envelope, signal) {
      return call('installations', 'installations', 'POST', envelope, config.enrollmentTimeoutMs, signal, shaped('enrollment', 'installations'));
    },
    renewSession(envelope, signal) {
      return call('sessions', 'sessions', 'POST', envelope, config.timeoutMs, signal, shaped('renewal', 'sessions'));
    },
    releaseOperation(installationId, operationId, signal) {
      return call('operations/release', `installations/${encodeURIComponent(installationId)}/operations/${encodeURIComponent(operationId)}/release`,
        'POST', undefined, config.timeoutMs, signal, async (response) => ok(true, response.status));
    },
  });
}

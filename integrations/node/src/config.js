import net from 'node:net';
import { SentomaruConfigError } from './errors.js';

export const MAX_TIMEOUT_MS = 5 * 60 * 1000;
const SCOPE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const noop = () => {};
const defaultLogger = { info: noop, warn: (...a) => console.warn(...a), error: (...a) => console.error(...a) };

function parseUrl(value, label, errors) {
  if (value === undefined || value === null || value === '') return undefined;
  try {
    const url = new URL(String(value));
    if (url.protocol !== 'https:' && url.protocol !== 'http:') {
      errors.push(`${label} deve ser uma URL http(s).`);
      return undefined;
    }
    if (url.username || url.password) errors.push(`${label} não pode carregar usuário ou senha.`);
    return url;
  } catch {
    errors.push(`${label} não é uma URL absoluta válida.`);
    return undefined;
  }
}

/**
 * Valida e congela a configuração. `environment` é sempre explícito (padrão `production`) e nunca é inferido de NODE_ENV:
 * esquecer de configurar resulta no modo seguro. Lança SentomaruConfigError com todos os erros de uma vez.
 */
export function normalizeConfig(input = {}) {
  const errors = [];
  const environment = input.environment ?? 'production';
  if (environment !== 'development' && environment !== 'production') {
    errors.push("environment deve ser 'development' ou 'production'.");
  }
  const dev = environment === 'development';
  const enabled = input.enabled ?? true;
  const disabledAcknowledged = input.disabledAcknowledged ?? false;
  const failOpen = input.failOpen ?? false;
  const allowAnonymousContext = input.allowAnonymousContext ?? false;
  const knownProxies = [...(input.knownProxies ?? [])];
  const timeoutMs = input.timeoutMs ?? 2000;
  const enrollmentTimeoutMs = input.enrollmentTimeoutMs ?? 10000;

  for (const key of ['org', 'app', 'env']) {
    if (typeof input[key] !== 'string' || !SCOPE.test(input[key])) {
      errors.push(`${key} é obrigatório (letras, dígitos, '.', '_' e '-', até 64 caracteres).`);
    }
  }
  for (const [key, value] of [['timeoutMs', timeoutMs], ['enrollmentTimeoutMs', enrollmentTimeoutMs]]) {
    if (!Number.isFinite(value) || value <= 0) errors.push(`${key} deve ser um número positivo (milissegundos).`);
    else if (value > MAX_TIMEOUT_MS) errors.push(`${key} deve ser de no máximo 5 minutos.`);
  }
  for (const proxy of knownProxies) {
    if (net.isIP(String(proxy)) === 0) errors.push(`knownProxies: '${String(proxy)}' não é um endereço IP.`);
  }

  const baseAddress = parseUrl(input.baseAddress, 'baseAddress', errors);
  const publicBaseUrl = parseUrl(input.publicBaseUrl, 'publicBaseUrl', errors);

  if (!enabled) {
    if (!dev && !disabledAcknowledged) {
      errors.push('enabled=false fora de development exige disabledAcknowledged=true.');
    }
  } else {
    if (allowAnonymousContext && !dev) errors.push('allowAnonymousContext=true só é permitido em development.');
    if (failOpen && !dev) errors.push('failOpen=true só é permitido em development.');
    if (!baseAddress) errors.push('baseAddress é obrigatório.');
    else if (!dev && baseAddress.protocol !== 'https:') errors.push('baseAddress deve usar https fora de development.');
    if (typeof input.workloadToken !== 'string' || input.workloadToken.trim() === '') {
      errors.push('workloadToken é obrigatório (leia do secret store, nunca de arquivo versionado).');
    }
    if (!dev && !publicBaseUrl && knownProxies.length === 0) {
      errors.push('publicBaseUrl ou knownProxies é obrigatório fora de development.');
    }
    if (publicBaseUrl && !dev && publicBaseUrl.protocol !== 'https:') {
      errors.push('publicBaseUrl deve usar https fora de development.');
    }
  }
  if (errors.length) throw new SentomaruConfigError(errors);

  const logger = { ...defaultLogger, ...(input.logger ?? {}) };
  if (!enabled && !dev) {
    logger.error('Sentomaru DESABILITADO fora de development (disabledAcknowledged=true): toda operação protegida roda sem verificação.');
  }
  return Object.freeze({
    environment,
    development: dev,
    enabled,
    disabledAcknowledged,
    baseAddress,
    publicBaseUrl,
    knownProxies: Object.freeze(knownProxies),
    org: input.org,
    app: input.app,
    env: input.env,
    workloadToken: input.workloadToken,
    timeoutMs,
    enrollmentTimeoutMs: Math.max(timeoutMs, enrollmentTimeoutMs),
    failOpen,
    allowAnonymousContext,
    tokenBindingIdpIssuer: input.tokenBindingIdpIssuer || undefined,
    subjectClaims: Object.freeze(input.subjectClaims ?? ['sub', 'id_usuario']),
    tenantClaims: Object.freeze(input.tenantClaims ?? ['tenant', 'tenant_id', 'id_varejista', 'IdVarejista']),
    contextResolver: input.contextResolver,
    getPrincipal: input.getPrincipal,
    authorizeCaller: input.authorizeCaller,
    challengeHandler: input.challengeHandler,
    onDecision: input.onDecision,
    fetch: input.fetch,
    logger,
  });
}

/** Caminho com escopo `/v1/{org}/{app}/{env}/{endpoint}`. */
export function scopedPath(config, endpoint) {
  const part = (v) => encodeURIComponent(v);
  return `/v1/${part(config.org)}/${part(config.app)}/${part(config.env)}/${endpoint.replace(/^\/+/, '')}`;
}

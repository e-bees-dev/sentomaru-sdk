import { normalizeConfig } from './config.js';
import { createClient } from './client.js';
import { createNotices, decide } from './pipeline.js';
import { createRelay } from './relay.js';

/**
 * Cria o adaptador. Valida a configuração (lança SentomaruConfigError) e monta o cliente. `client` pode ser injetado em testes.
 * Os adaptadores de framework (express.js, fastify.js) usam `decide` e `relay` desta instância.
 */
export function createSentomaru(input = {}) {
  const config = normalizeConfig(input);
  const client = input.client ?? (config.enabled ? createClient(config) : null);
  const notices = createNotices();
  return Object.freeze({
    config,
    client,
    relay: client ? createRelay({ config, client }) : null,
    decide: (request, route, extra = {}) => decide({ config, client, notices, request, principal: extra.principal, signal: extra.signal }, route),
  });
}

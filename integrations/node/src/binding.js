import { createHash } from 'node:crypto';

const blank = (v) => v === undefined || v === null || String(v).trim() === '';

/**
 * E-06: `hex(SHA-256("{org}:{app}:{idpIssuer}:{sub}:{tokenIdentifier}"))`; nulo se qualquer parte for vazia (um identificador vazio
 * tornaria o hash estável por usuário). O token, o `sub` e o identificador nunca vão ao Sentomaru.
 */
export function computeTokenBinding(org, app, idpIssuer, sub, tokenIdentifier) {
  if ([org, app, idpIssuer, sub, tokenIdentifier].some(blank)) return null;
  return createHash('sha256').update(`${org}:${app}:${idpIssuer}:${sub}:${tokenIdentifier}`, 'utf8').digest('hex');
}

/** Hash da requisição a partir das claims do principal JÁ autenticado (`sub`; `sid`, senão `jti`), ou null. */
export function tokenBindingForPrincipal(config, principal) {
  if (!config.tokenBindingIdpIssuer || !principal || typeof principal !== 'object') return null;
  const sub = principal.sub ?? principal.nameid;
  const tokenId = principal.sid ?? principal.jti;
  return computeTokenBinding(config.org, config.app, config.tokenBindingIdpIssuer, sub, tokenId);
}

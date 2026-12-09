import net from 'node:net';
import { BodyTooLargeError, ForwardFormatError, MissingRawBodyError } from './errors.js';

/** Corpo máximo encaminhado para verificação (limite do perfil, 64 KiB). */
export const MAX_BODY_BYTES = 65536;
export const SIGNALS_HEADER = 'x-sentomaru-signals';

/**
 * Únicos cabeçalhos que saem para o Sentomaru: componentes cobertos pelo perfil RFC 9421, Signature/Signature-Input,
 * Content-Type/Content-Length e os sinais observados pelo cliente. Authorization, Cookie e qualquer outro nunca saem.
 */
export const FORWARDED_HEADERS = Object.freeze(new Set([
  'content-type', 'content-length', 'content-digest',
  'x-sentomaru-profile', 'x-sentomaru-org', 'x-sentomaru-app', 'x-sentomaru-environment',
  'x-sentomaru-session', 'x-sentomaru-operation',
  'signature', 'signature-input', 'x-sentomaru-signals',
  'x-sentomaru-operation-id', 'x-sentomaru-tx-signature',
  // #507: a coordenada que o app declara, repassada como chegou (byte a byte, pode estar coberta pela assinatura) e nunca registrada.
  'x-sentomaru-location',
]));

/**
 * Requisição neutra de framework que o adaptador consome:
 * `{ method, url, headers?, rawHeaders?, remoteAddress?, encrypted?, body?, bodyTooLarge? }`.
 * `url` é o request-target CRU de origem (caminho + query, com a montagem do framework, sem decodificar).
 * `body` são os bytes crus recebidos.
 */

/** Pares [nome minúsculo, valor] na ordem recebida; `rawHeaders` preserva duplicatas, `headers` é o plano B. */
export function headerPairs(request) {
  const pairs = [];
  if (Array.isArray(request.rawHeaders)) {
    for (let i = 0; i + 1 < request.rawHeaders.length; i += 2) {
      pairs.push([String(request.rawHeaders[i]).toLowerCase(), String(request.rawHeaders[i + 1])]);
    }
    return pairs;
  }
  for (const [name, value] of Object.entries(request.headers ?? {})) {
    if (value === undefined || value === null) continue;
    for (const v of Array.isArray(value) ? value : [value]) pairs.push([name.toLowerCase(), String(v)]);
  }
  return pairs;
}

export function headerValues(request, name) {
  const wanted = name.toLowerCase();
  return headerPairs(request).filter(([n]) => n === wanted).map(([, v]) => v);
}

/** Ambos Signature e Signature-Input presentes e não vazios. A validade é decidida só pelo servidor. */
export function hasProofHeaders(request) {
  const present = (name) => headerValues(request, name).some((v) => v.trim() !== '');
  return present('signature-input') && present('signature');
}

function canonicalIp(address) {
  let ip = String(address ?? '').replace(/%.*$/, '');
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(ip);
  if (mapped) ip = mapped[1];
  const kind = net.isIP(ip);
  if (kind === 4) return ip;
  if (kind === 6) {
    try {
      return new URL(`http://[${ip}]`).hostname;
    } catch {
      return undefined;
    }
  }
  return undefined;
}

export function fromKnownProxy(request, knownProxies) {
  if (!knownProxies || knownProxies.length === 0) return false;
  const peer = canonicalIp(request.remoteAddress);
  return peer !== undefined && knownProxies.some((p) => canonicalIp(p) === peer);
}

// request-target: só caracteres que um cliente correto já envia codificados. Qualquer outro (espaço, não-ASCII, '\', '[', '|',
// '"', '{', '#') é recusado em vez de normalizado: a prova foi assinada sobre uma forma só e a API não normaliza por nós.
const RAW_TARGET = /^\/[A-Za-z0-9\-._~!$&'()*+,;=:@/?]*(?:%[0-9A-Fa-f]{2}[A-Za-z0-9\-._~!$&'()*+,;=:@/?]*)*$/;
const DOT_SEGMENT = /(^|\/)(?:\.|%2[eE])(?:\.|%2[eE])?(?=\/|$)/;

/** @target-uri a partir da base pública configurada e do caminho+query crus da requisição. */
function targetUnderPublicBase(publicBase, rawTarget) {
  // Regra 4.7.0 do adaptador .NET: caminho que começa com "//" ou "/\" é referência de rede e trocaria a autoridade.
  if (rawTarget.startsWith('//') || rawTarget.startsWith('/\\')) {
    throw new ForwardFormatError('the request path is a network-path reference');
  }
  if (!RAW_TARGET.test(rawTarget)) throw new ForwardFormatError('the request target has characters that must be percent-encoded');
  const queryAt = rawTarget.indexOf('?');
  const path = queryAt < 0 ? rawTarget : rawTarget.slice(0, queryAt);
  if (DOT_SEGMENT.test(path)) throw new ForwardFormatError('the request path has dot segments');
  const base = new URL(publicBase);
  const target = `${base.origin}${rawTarget}`;
  // A autoridade resolvida tem de ser exatamente a configurada.
  if (new URL(target).origin !== base.origin) throw new ForwardFormatError('the resolved authority is not the configured one');
  return target;
}

const HOST = /^(?:[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?|\[[0-9A-Fa-f:.]+\])(?::\d{1,5})?$/;

function targetFromRequest(request, knownProxies, rawTarget) {
  if (!RAW_TARGET.test(rawTarget) || rawTarget.startsWith('//')) {
    throw new ForwardFormatError('the request target is not a plain origin-form path');
  }
  const queryAt = rawTarget.indexOf('?');
  if (DOT_SEGMENT.test(queryAt < 0 ? rawTarget : rawTarget.slice(0, queryAt))) {
    throw new ForwardFormatError('the request path has dot segments');
  }
  let scheme = request.encrypted ? 'https' : 'http';
  const hosts = headerValues(request, 'host');
  let host = hosts.length === 1 ? hosts[0].trim() : '';
  if (fromKnownProxy(request, knownProxies)) {
    const proto = headerValues(request, 'x-forwarded-proto');
    if (proto.length === 1 && proto[0].trim() === 'https') scheme = 'https';
    const fwd = headerValues(request, 'x-forwarded-host');
    if (fwd.length > 1) throw new ForwardFormatError('several X-Forwarded-Host values');
    if (fwd.length === 1 && fwd[0].trim() !== '') host = fwd[0].trim();
  }
  if (!HOST.test(host)) throw new ForwardFormatError('the Host is missing or malformed');
  let url;
  try {
    url = new URL(`${scheme}://${host}/`);
  } catch {
    throw new ForwardFormatError('the Host is malformed');
  }
  if (url.host === '' || url.pathname !== '/' || url.search || url.username || url.password) {
    throw new ForwardFormatError('the Host is malformed');
  }
  return `${url.origin}${rawTarget}`;
}

/**
 * @target-uri, nesta precedência: sobrescrita da rota, publicBaseUrl da configuração, a própria requisição. X-Forwarded-Proto/Host só
 * valem quando o par direto está em knownProxies. Nunca reconstruído pela URL parseada: o caminho e a query saem como chegaram.
 */
export function buildTargetUri(request, config, publicBaseOverride) {
  const rawTarget = typeof request.url === 'string' ? request.url : '';
  const publicBase = publicBaseOverride || config.publicBaseUrl?.href;
  if (publicBase) return targetUnderPublicBase(publicBase, rawTarget);
  return targetFromRequest(request, config.knownProxies, rawTarget);
}

function rawBodyOf(request) {
  if (request.bodyTooLarge) throw new BodyTooLargeError();
  const body = request.body;
  if (body === undefined || body === null) throw new MissingRawBodyError();
  if (!(body instanceof Uint8Array)) throw new MissingRawBodyError();
  if (body.length > MAX_BODY_BYTES) throw new BodyTooLargeError();
  return body;
}

/** Monta o ForwardedMessageDto: `{ method, uri, headers, body }`. Corpo em Base64 dos bytes crus; vazio é "". */
export function buildForwardedMessage(request, config, publicBaseOverride) {
  const uri = buildTargetUri(request, config, publicBaseOverride);
  const body = rawBodyOf(request);
  const headers = {};
  const counts = new Map();
  for (const [name, value] of headerPairs(request)) {
    if (!FORWARDED_HEADERS.has(name)) continue;
    counts.set(name, (counts.get(name) ?? 0) + 1);
    (headers[name] ??= []).push(value);
  }
  // Sinais observados pelo cliente só valem como um valor; vários são descartados (ausente = desconhecido).
  if (counts.get(SIGNALS_HEADER) !== undefined && counts.get(SIGNALS_HEADER) !== 1) delete headers[SIGNALS_HEADER];
  return {
    method: String(request.method ?? '').toUpperCase(),
    uri,
    headers,
    body: body.length === 0 ? '' : Buffer.from(body.buffer, body.byteOffset, body.byteLength).toString('base64'),
  };
}

// Plano 46 / W-B02 (paridade com o Sentomaru.AspNetCore 4.4x): o lado do consumidor da presença transacional web (#626) e a conferência
// offline do recibo de presença (#636), mais os sinais DBSC da renovação (#603). O pacote só repassa: monta os corpos no formato que as rotas
// aceitam e confere as respostas contra o contrato. A asserção WebAuthn quem confere é o servidor Sentomaru. A única verificação de assinatura
// aqui é a do RECIBO que o servidor emitiu, com a chave pública do Trust já publicada (ECDSA P-256, IEEE P1363), sem segredo nenhum.

import { createHash, createPublicKey, verify } from 'node:crypto';

export const PRESENCE_RECEIPT_SCHEMA = 'sentomaru-web-presence-receipt/2';

const REF = /^[A-Za-z0-9._:-]{1,128}$/;
const OPERATION = /^[a-z0-9._-]{1,64}$/;
const ORIGIN = /^https:\/\/[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?$/;
const B64URL = /^[A-Za-z0-9_-]+$/;
const SCOPE = /^[a-z0-9][a-z0-9-]{0,62}\/[a-z0-9][a-z0-9-]{0,62}\/[a-z0-9][a-z0-9-]{0,62}$/;
const RP_ID = /^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/;
const KEY_ID = /^[a-z0-9][a-z0-9.-]{0,79}$/;

const chars = bytes => Math.floor((bytes * 4 + 2) / 3);
const str = v => typeof v === 'string';

/** subjectRef e operationId: `[A-Za-z0-9._:-]`, 1 a 128. */
export const isValidPresenceRef = value => str(value) && REF.test(value);

/** operation: `[a-z0-9._-]`, 1 a 64. */
export const isValidPresenceOperation = value => str(value) && OPERATION.test(value);

/** base64url sem preenchimento, exatamente `length` bytes, e canônico (os bits baixos do último caractere zerados). */
export function canonicalBase64Url(text, length) {
  if (!str(text) || text.length !== chars(length) || !B64URL.test(text)) return false;
  const bytes = Buffer.from(text, 'base64url');
  return bytes.length === length && bytes.toString('base64url') === text;
}

/** SHA-256 dos bytes exatos que o backend executa, em base64url: o `payloadDigest` do desafio e da asserção. Texto vira UTF-8. */
export function presencePayloadDigest(payload) {
  return createHash('sha256').update(typeof payload === 'string' ? Buffer.from(payload, 'utf8') : payload).digest('base64url');
}

/** As origens do PRÓPRIO backend (nunca da página): 1 a 4, `https://host[:porta]`, sem repetir. */
export function validPresenceOrigins(origins) {
  return Array.isArray(origins) && origins.length >= 1 && origins.length <= 4 && origins.every(o => str(o) && ORIGIN.test(o))
    && new Set(origins).size === origins.length;
}

const b64 = (text, maxChars) => str(text) && text.length > 0 && text.length <= maxChars && B64URL.test(text) && text.length % 4 !== 1;

/** O corpo de `POST web/presence-credentials` está no formato que a rota aceita (a rota limita os bytes decodificados). */
export function validPresenceRegistration(r) {
  return !!r && isValidPresenceRef(r.subjectRef) && str(r.rpId) && r.rpId.length > 0 && r.rpId.length <= 253 && validPresenceOrigins(r.origins)
    && b64(r.clientDataJson, chars(4096)) && b64(r.attestationObject, chars(8192)) && b64(r.credentialId, chars(1023));
}

/**
 * O membro `presence` da avaliação web v2 (a asserção de `getPresenceAssertion` mais as origens do backend), ou `null` quando algum membro
 * está fora do formato que a rota aceita: o servidor recusaria o corpo inteiro, então nada é enviado.
 */
export function buildPresenceAssertion({ subjectRef, operationId, payloadDigest, nonce, credentialId, origins, clientDataJson, authenticatorData, signature } = {}) {
  if (!canonicalBase64Url(payloadDigest, 32) || !canonicalBase64Url(nonce, 16) || !validPresenceOrigins(origins) || !b64(credentialId, chars(1023))
    || !b64(clientDataJson, chars(4096)) || !b64(authenticatorData, chars(1024)) || !b64(signature, chars(1024))) return null;
  if (!isValidPresenceRef(subjectRef) || !isValidPresenceRef(operationId)) return null;
  return { subjectRef, operationId, payloadDigest, nonce, credentialId, origins: [...origins], clientDataJson, authenticatorData, signature };
}

/**
 * Os bytes que a chave do Trust assinou (contracts/web/web-presence-v1.md seção 6.1): schema, scope, subjectRef, operation, operationId,
 * payloadDigest, nonce, credentialIdSha256, `uv`/`up`, rpId, verifiedAt (segundos Unix em decimal) e keyId, unidos por LF sem LF final.
 * `null` quando o schema não é a v2 ou um membro está fora do formato.
 */
export function presenceReceiptMessage(r) {
  if (!r || typeof r !== 'object') return null;
  if (r.schema !== PRESENCE_RECEIPT_SCHEMA || !str(r.scope) || !SCOPE.test(r.scope) || !isValidPresenceRef(r.subjectRef)
    || !isValidPresenceOperation(r.operation) || !isValidPresenceRef(r.operationId) || !canonicalBase64Url(r.payloadDigest, 32)
    || !canonicalBase64Url(r.nonce, 16) || !canonicalBase64Url(r.credentialIdSha256, 32) || typeof r.userVerified !== 'boolean'
    || !str(r.rpId) || !RP_ID.test(r.rpId) || !str(r.keyId) || !KEY_ID.test(r.keyId)
    || !Number.isSafeInteger(r.verifiedAt) || r.verifiedAt < 0) return null;
  return Buffer.from([r.schema, r.scope, r.subjectRef, r.operation, r.operationId, r.payloadDigest, r.nonce, r.credentialIdSha256,
    r.userVerified ? 'uv' : 'up', r.rpId, String(r.verifiedAt), r.keyId].join('\n'), 'utf8');
}

function p256Key(pem) {
  try {
    const key = createPublicKey({ key: pem, format: 'pem' });
    return key.asymmetricKeyType === 'ec' && key.asymmetricKeyDetails?.namedCurve === 'prime256v1' ? key : null;
  } catch {
    return null;
  }
}

/**
 * Conferência offline do recibo de presença com a chave pública do Trust do `keyId` dele (PEM de
 * `/.well-known/sentomaru-trust-keys/keys/{keyId}.pub`): ECDSA P-256 SHA-256, assinatura IEEE P1363 (64 bytes, base64url canônico) sobre
 * `presenceReceiptMessage`. `publicKey` é o PEM, ou uma função `keyId => PEM | null` (só a chave que o próprio recibo nomeia confere).
 * Falso para qualquer outra coisa; nunca lança. Prova que o servidor Sentomaru emitiu o recibo, não que ele é recente nem que é desta operação:
 * compare `verifiedAt` com a sua janela e use `presenceReceiptMatches`.
 */
export function verifyPresenceReceipt(receipt, publicKey) {
  const message = presenceReceiptMessage(receipt);
  if (!message || !canonicalBase64Url(receipt.signature, 64)) return false;
  let pem = publicKey;
  if (typeof publicKey === 'function') {
    try { pem = publicKey(receipt.keyId); } catch { return false; }
  }
  if (!str(pem) || pem.trim() === '') return false;
  const key = p256Key(pem);
  if (!key) return false;
  try {
    return verify('sha256', message, { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(receipt.signature, 'base64url'));
  } catch {
    return false;
  }
}

/** O recibo é deste escopo (`org/app/env`), conta, operação, id e resumo (comparação exata). Sozinho não prova nada: junto de `verifyPresenceReceipt`. */
export function presenceReceiptMatches(receipt, { scope, subjectRef, operation, operationId, payloadDigest } = {}) {
  return !!receipt && receipt.scope === scope && receipt.subjectRef === subjectRef && receipt.operation === operation
    && receipt.operationId === operationId && receipt.payloadDigest === payloadDigest;
}

const DBSC_IDS = { WEB_DBSC_BINDING_DOWNGRADE: 'dbscBindingDowngrade', WEB_DBSC_SESSION_HIJACK: 'dbscSessionHijack' };

/** Os dois sinais DBSC de uma resposta de `web/dbsc/refreshes`, em pares `{ signalId, state }` para a avaliação web (nada com a chave do servidor desligada). */
export function dbscSignalPairs(refresh) {
  const signals = Array.isArray(refresh?.signals) ? refresh.signals : [];
  return signals.filter(s => s && Object.hasOwn(DBSC_IDS, s.signalId) && str(s.state)).map(s => ({ signalId: s.signalId, state: s.state }));
}

/**
 * Os sinais DBSC da renovação para o `webSignals` do Fraud (contrato v1.3): `DETECTED` é true, `NOT_DETECTED` false, `UNKNOWN` ou ausente fica
 * de fora (nunca false). `null` quando não sobra nada.
 */
export function dbscWebSignals(refresh) {
  const out = {};
  for (const { signalId, state } of dbscSignalPairs(refresh)) {
    if (state === 'DETECTED') out[DBSC_IDS[signalId]] = true;
    else if (state === 'NOT_DETECTED') out[DBSC_IDS[signalId]] = false;
  }
  return Object.keys(out).length ? out : null;
}

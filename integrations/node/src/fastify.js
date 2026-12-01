import { Readable } from 'node:stream';
import { readRawBody } from './body.js';
import { scheduleRelease } from './express.js';

/**
 * Hook `preParsing` do Fastify de uma operação protegida (a autenticação do consumidor roda antes, em `onRequest`, e deixa o principal em
 * `request.auth` ou `request.user`, ou em `getPrincipal`). Lê o corpo cru do payload, decide e devolve ao Fastify um stream com os mesmos
 * bytes, para o parser seguir normalmente. Recusa responde `{code, ...}` e encerra a requisição.
 *
 *   fastify.post('/pedidos', { preParsing: protectHook(sentomaru, { operation: 'criar-pedido' }) }, handler)
 */
export function protectHook(sentomaru, route) {
  return async function sentomaruPreParsing(request, reply, payload) {
    const raw = await readRawBody(payload);
    const principal = typeof sentomaru.config.getPrincipal === 'function'
      ? sentomaru.config.getPrincipal(request)
      : (request.auth ?? request.user);
    const decision = await sentomaru.decide({
      method: request.raw.method,
      url: request.raw.url,
      rawHeaders: request.raw.rawHeaders,
      headers: request.raw.headers,
      remoteAddress: request.raw.socket?.remoteAddress,
      encrypted: Boolean(request.raw.socket?.encrypted),
      body: raw.body,
      bodyTooLarge: Boolean(raw.tooLarge),
    }, route, { principal });
    if (decision.kind === 'refuse') {
      if (raw.tooLarge) reply.header('connection', 'close');
      reply.code(decision.statusCode).send(decision.error);
      return reply;
    }
    request.sentomaru = Object.freeze({
      decision,
      evaluation: decision.evaluation,
      operationId: decision.operationId ?? null,
      firstAdmission: decision.firstAdmission ?? null,
      observation: decision.observation ?? null,
      stepUpProceeded: Boolean(decision.stepUpProceeded),
    });
    scheduleRelease(sentomaru, reply.raw, decision);
    const replay = Readable.from(raw.body && raw.body.length ? [Buffer.from(raw.body)] : []);
    // O Fastify conta os bytes pelo Content-Length declarado: o stream devolvido guarda o tamanho original.
    replay.receivedEncodedLength = raw.body?.length ?? 0;
    return replay;
  };
}

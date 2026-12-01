import { MAX_BODY_BYTES } from './extract.js';

/**
 * Lê o corpo cru de um stream Node (IncomingMessage) até MAX_BODY_BYTES. Devolve `{ body }` ou `{ tooLarge: true }`.
 * Content-Length acima do limite recusa sem ler. Sem Content-Length (chunked) o limite vale do mesmo jeito.
 */
export async function readRawBody(stream, limit = MAX_BODY_BYTES) {
  const declared = Number(stream.headers?.['content-length']);
  if (Number.isFinite(declared) && declared > limit) return { tooLarge: true };
  const chunks = [];
  let size = 0;
  for await (const chunk of stream) {
    const buf = typeof chunk === 'string' ? Buffer.from(chunk) : chunk;
    size += buf.length;
    if (size > limit) return { tooLarge: true };
    chunks.push(buf);
  }
  return { body: Buffer.concat(chunks, size) };
}

/**
 * Corpo cru de uma requisição Node: o que o middleware do framework já capturou (`rawBody`) ou, se o stream ainda não foi
 * consumido, o próprio stream. Stream já consumido sem captura devolve `{}` (o chamador trata como erro de integração).
 */
export async function acquireRawBody(req) {
  if (req.rawBody instanceof Uint8Array) {
    return req.rawBody.length > MAX_BODY_BYTES ? { tooLarge: true } : { body: req.rawBody };
  }
  if (req.readableEnded || req.destroyed || req.readable === false) return {};
  const result = await readRawBody(req);
  if (result.body) req.rawBody = result.body;
  return result;
}

/** Callback `verify` para express.json()/urlencoded()/raw(): guarda os bytes crus que o parser leu. */
export function captureRawBody(req, _res, buffer) {
  if (buffer instanceof Uint8Array) req.rawBody = buffer;
}

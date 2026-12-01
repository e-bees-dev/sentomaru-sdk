import { acquireRawBody } from './body.js';
import { SIGNALS_HEADER } from './extract.js';

function neutralRequest(req, body) {
  return {
    method: req.method,
    url: req.originalUrl ?? req.url,
    rawHeaders: req.rawHeaders,
    headers: req.headers,
    remoteAddress: req.socket?.remoteAddress,
    encrypted: Boolean(req.socket?.encrypted),
    ...body,
  };
}

async function neutralFrom(sentomaru, req, res) {
  const raw = await acquireRawBody(req);
  if (raw.tooLarge) res.setHeader?.('connection', 'close');
  if (!raw.body && !raw.tooLarge) {
    sentomaru.config.logger.error('Sentomaru: o corpo cru não foi capturado antes do parser. Use express.json({ verify: captureRawBody }) ' +
      'ou monte o middleware antes de qualquer parser de corpo.');
  }
  return neutralRequest(req, { body: raw.body, bodyTooLarge: Boolean(raw.tooLarge) });
}

const principalOf = (sentomaru, req) =>
  (typeof sentomaru.config.getPrincipal === 'function' ? sentomaru.config.getPrincipal(req) : (req.auth ?? req.user));

function sendJson(res, status, payload, headers = {}) {
  for (const [name, value] of Object.entries(headers)) res.setHeader(name, value);
  res.status(status).json(payload);
}

/**
 * Middleware Express/Connect de uma operação protegida. A operação vem da rota (declaração do consumidor), nunca do cabeçalho.
 * Em caso de recusa responde `{code, ...}` com o status da decisão; em caso de prosseguir chama `next()` e deixa `req.sentomaru`
 * (`{ decision, evaluation, operationId, firstAdmission, observation }`). Se o id de operação admitido pela primeira vez terminar em 5xx,
 * o id é liberado (melhor esforço) para o retry do app não receber 409 por 24 h.
 */
export function protect(sentomaru, route) {
  return async function sentomaruProtect(req, res, next) {
    try {
      const request = await neutralFrom(sentomaru, req, res);
      const decision = await sentomaru.decide(request, route, { principal: principalOf(sentomaru, req) });
      if (decision.kind === 'refuse') {
        sendJson(res, decision.statusCode, decision.error);
        return;
      }
      req.sentomaru = Object.freeze({
        decision,
        evaluation: decision.evaluation,
        operationId: decision.operationId ?? null,
        firstAdmission: decision.firstAdmission ?? null,
        observation: decision.observation ?? null,
        stepUpProceeded: Boolean(decision.stepUpProceeded),
      });
      scheduleRelease(sentomaru, res, decision);
      next();
    } catch (error) {
      next(error);
    }
  };
}

export function scheduleRelease(sentomaru, res, decision) {
  const evaluation = decision.evaluation;
  if (decision.reason !== 'verified' || !evaluation || decision.firstAdmission !== true || !decision.operationId) return;
  res.once('finish', () => {
    if (res.statusCode < 500) return;
    Promise.resolve(sentomaru.client?.releaseOperation(evaluation.installationId, decision.operationId, AbortSignal.timeout(5000)))
      .then((released) => {
        if (released && !released.ok) sentomaru.config.logger.warn(`Sentomaru: não liberou o id de operação (${released.code}).`);
      })
      .catch((error) => sentomaru.config.logger.warn(`Sentomaru: a liberação do id de operação falhou: ${error?.name ?? 'Error'}.`));
  });
}

const ROUTES = [
  { re: /^\/challenges\/?$/, method: 'issueChallenge' },
  { re: /^\/v1\/([^/]+)\/([^/]+)\/([^/]+)\/installations\/?$/, method: 'completeEnrollment' },
  { re: /^\/v1\/([^/]+)\/([^/]+)\/([^/]+)\/sessions\/?$/, method: 'renewSession' },
];

/**
 * Roteador de repasse pronto: `app.use('/integrity', relay(sentomaru))` expõe `POST /challenges`, `POST /v1/:org/:app/:env/installations` e
 * `POST /v1/:org/:app/:env/sessions`. O desafio exige sessão autenticada (`req.auth`/`req.user` ou `getPrincipal`) e `authorizeCaller`.
 * Monte antes de qualquer parser de corpo (ou capture os bytes crus no parser).
 */
export function relay(sentomaru) {
  return async function sentomaruRelay(req, res, next) {
    if (req.method !== 'POST') return next();
    const path = (req.path ?? new URL(req.url, 'http://x').pathname);
    const route = ROUTES.map((r) => ({ ...r, m: r.re.exec(path) })).find((r) => r.m);
    if (!route) return next();
    if (!sentomaru.relay) {
      sendJson(res, 503, { code: 'sentomaru-disabled' });
      return;
    }
    try {
      const request = await neutralFrom(sentomaru, req, res);
      const env = route.m[3];
      const result = await sentomaru.relay[route.method](request, { env, principal: principalOf(sentomaru, req) });
      sendJson(res, result.status, result.body, result.headers);
    } catch (error) {
      next(error);
    }
  };
}

export { SIGNALS_HEADER };

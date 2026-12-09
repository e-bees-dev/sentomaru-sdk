// Plano 46 / W-B02 (#601) + W-B15 (#607): Shield Web parity helpers for Node/TS backends.
// Covers CspRelay, WebPolicyEvaluator (v1 shadow + v2 AcceptEnforce + per-operation fail-open/fail-closed),
// WebSessionGuard (key registration/revocation/nonce/proof with HMAC pseudonymization), and WebLoginFraudReporter (with subjectLabel).
// W-B02 parity (w191): transactional presence (#626), the presence member of the v2 evaluation, DBSC challenge/registration/refresh (#603/#631)
// and the DBSC refresh signals into Fraud, with the same format checks and answer checks as Sentomaru.AspNetCore.

import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import {
  buildPresenceAssertion, canonicalBase64Url, dbscWebSignals, isValidPresenceOperation, isValidPresenceRef, validPresenceRegistration,
} from './web-presence.js';

const DEFAULT_TIMEOUT_MS = 3000;

function scopeBase(baseAddress, org, app, env) {
  return `${String(baseAddress).replace(/\/+$/, '')}/v1/${encodeURIComponent(org)}/${encodeURIComponent(app)}/${encodeURIComponent(env)}`;
}

/** Deterministic, non-PII web deviceId matching SentomaruFraud.WebDeviceId ("web-" + sha256 truncated hex; blank part falls back, '|' becomes '_', nothing is trimmed). */
export function webDeviceId(tenantPart = '-', userPart = '-', browserClass = 'web') {
  const clean = (s, fallback) => (String(s ?? '').trim() ? String(s).replace(/\|/g, '_') : fallback);
  const raw = `${clean(tenantPart, '-')}|${clean(userPart, '-')}|${clean(browserClass, 'web')}`;
  return `web-${createHash('sha256').update(raw, 'utf8').digest('hex').slice(0, 32)}`;
}

/** Pseudonymizes a session or account handle using HMAC-SHA256 so raw session IDs never leave the host backend. */
export function pseudonymizeRef(hmacKey, domain, ...parts) {
  if (!String(hmacKey ?? '').trim() || !String(domain ?? '').trim()) throw new TypeError('hmacKey and domain are required');
  if (parts.length === 0 || parts.some(p => typeof p !== 'string')) throw new TypeError('every part must be a string');
  return createHmac('sha256', hmacKey).update(`${domain}|${parts.join('|')}`, 'utf8').digest('base64url');
}

const JA4_SHAPE = /^[0-9a-z]{10}_[0-9a-f]{12}_[0-9a-f]{12}$/;
const ANTI_ATO_KEYS = ['leakedCredentialHit', 'ja4Automation', 'ja4Fingerprint', 'asnDatacenterOrTor', 'cdpAutomation'];

/**
 * Plano 46 / W-B11 + W-B12 (#608): keeps only the Anti-ATO members of Fraud contract v1.2 the backend really declared. A null or absent value is
 * left out (never sent as false); a ja4Fingerprint outside the JA4 shape is dropped. Returns null when nothing is left.
 */
export function antiAtoWebSignals(input = {}) {
  const out = {};
  for (const key of ANTI_ATO_KEYS) {
    const value = input?.[key];
    if (key === 'ja4Fingerprint') { if (typeof value === 'string' && JA4_SHAPE.test(value)) out[key] = value; }
    else if (typeof value === 'boolean') out[key] = value;
  }
  return Object.keys(out).length ? out : null;
}

/** Fail-open (#608, ExampleBackend#1819): a leaked-credential check that did not complete declares nothing, never "not leaked"; only the boolean goes out. */
export function leakedCredentialSignal(result) {
  return result && result.checked === true && typeof result.compromised === 'boolean' ? { leakedCredentialHit: result.compromised } : null;
}

/**
 * Plano 46 / W-B12 + W-B14 (#608/#609): maps the X-Sentomaru-Edge-* headers of the edge connectors to Anti-ATO web signals, ONLY when the
 * integrator trusts its edge (trustEdgeHeaders, default false) and the provider is listed: a client reaching the origin without the edge can forge
 * them. The JA4 text goes as ja4Fingerprint (the server matches its curated table); an ASN declares asnDatacenterOrTor: true only when it is in the
 * integrator's own list (no list is downloaded), otherwise nothing. `headers` is a plain object (Node lower-cases names) or a Headers instance.
 * Same behaviour as the .NET adapter 4.37.0: the switch alone is not trust. The request must carry exactly one x-sentomaru-edge-auth equal
 * (fixed time) to `sharedSecret` (16 to 512 visible ASCII, the value configured on the connector); with the switch on and no valid secret nothing
 * is read (fail closed). Providers are the names the connectors stamp (cloudflare, aws-cloudfront, fastly-compute, envoy, nginx); the short
 * names cloudfront and fastly are aliases.
 */
const EDGE_PROVIDERS = new Set(['cloudflare', 'aws-cloudfront', 'fastly-compute', 'envoy', 'nginx']);
const EDGE_PROVIDER_ALIASES = { cloudfront: 'aws-cloudfront', fastly: 'fastly-compute' };
const canonicalProvider = p => { const v = String(p ?? '').trim().toLowerCase(); return EDGE_PROVIDER_ALIASES[v] ?? v; };
const validEdgeSecret = s => typeof s === 'string' && s.length >= 16 && s.length <= 512 && /^[!-~]+$/.test(s);

export function edgeWebSignals(headers, { trustEdgeHeaders = false, sharedSecret = null, trustedProviders = [], datacenterOrTorAsns = [] } = {}) {
  if (!trustEdgeHeaders || !headers || trustedProviders.length === 0 || !validEdgeSecret(sharedSecret)) return null;
  const raw = name => (typeof headers.get === 'function' ? headers.get(name) : headers[name]);
  const get = name => {
    const v = raw(name);
    return typeof v === 'string' && v.length > 0 && v.length <= 64 && !v.includes(',') ? v.trim() : null;
  };
  const auth = raw('x-sentomaru-edge-auth');
  if (typeof auth !== 'string' || auth.length === 0 || auth.length > 512 || auth.includes(',')) return null;
  const digest = v => createHash('sha256').update(v, 'utf8').digest();
  if (!timingSafeEqual(digest(auth), digest(sharedSecret))) return null;
  const stamped = get('x-sentomaru-edge-provider');
  const provider = stamped ? canonicalProvider(stamped) : null;
  if (!provider || !EDGE_PROVIDERS.has(provider) || !trustedProviders.map(canonicalProvider).includes(provider)) return null;
  const asnText = get('x-sentomaru-edge-asn');
  const asn = asnText && /^[0-9]{1,10}$/.test(asnText) ? Number(asnText) : null;
  return antiAtoWebSignals({
    ja4Fingerprint: get('x-sentomaru-edge-ja4'),
    asnDatacenterOrTor: asn && datacenterOrTorAsns.map(Number).includes(asn) ? true : null,
  });
}

/** The v1 answer: `advisory: true`, `mode: "shadow"` and a recommendation. */
export const isAdvisoryAnswer = d => !!d && d.advisory === true && d.mode === 'shadow' && typeof d.recommendation === 'string' && d.recommendation.length > 0;

/** The enforced v2 answer (`IsEnforced` of the .NET adapter): `advisory: false`, `mode: "enforce"`, `recommendation: "challenge"`, `challengeKind: "step_up"`. */
export const isEnforcedAnswer = d => !!d && d.advisory === false && d.mode === 'enforce' && d.recommendation === 'challenge' && d.challengeKind === 'step_up';

/**
 * w191 (Plano 46 / W-B12): the ASN of a request that came through a trusted edge, for the web evaluation's `asn` member (contract v2), or null.
 * OFF by default (`sendAsn`); the trust is the web evaluation path's (the .NET SentomaruEdgeSignals.ReadAsn): exactly one x-sentomaru-edge-auth
 * equal (fixed time) to `sharedSecret` and a provider the connectors stamp. The value is 1 to 4294967295, digits, optionally after `AS`; anything
 * else, absent or repeated is null. The integrator's own ASN list plays no part: the server matches its list and answers
 * `asnDatacenter.serverMatched`, a match of a declared number, never a verification. Turn it on only for a v2 client (`acceptEnforce`) whose
 * server has SENTOMARU_WEB_ASN_MATCH on outside production.
 */
export function edgeAsn(headers, { sendAsn = false, sharedSecret = null } = {}) {
  if (!sendAsn || !headers || !validEdgeSecret(sharedSecret)) return null;
  const raw = name => (typeof headers.get === 'function' ? headers.get(name) : headers[name]);
  const single = name => {
    const v = raw(name);
    return typeof v === 'string' && v.length > 0 && v.length <= 512 && !v.includes(',') ? v : null;
  };
  const auth = single('x-sentomaru-edge-auth');
  if (!auth) return null;
  const digest = v => createHash('sha256').update(v, 'utf8').digest();
  if (!timingSafeEqual(digest(auth), digest(sharedSecret))) return null;
  const provider = single('x-sentomaru-edge-provider');
  if (!provider || !EDGE_PROVIDERS.has(provider)) return null;
  const text = single('x-sentomaru-edge-asn');
  const match = text ? /^(?:AS)?([0-9]{1,10})$/.exec(text) : null;
  const asn = match ? Number(match[1]) : null;
  return asn !== null && asn >= 1 && asn <= 4294967295 ? asn : null;
}

const validAsn = asn => Number.isInteger(asn) && asn >= 1 && asn <= 4294967295;

/**
 * Creates a Shield Web client for Node/TS backends with per-operation resilience (`fail-open` vs `fail-closed`, OWASP A10:2025).
 */
export function createWebShieldClient({
  baseAddress,
  org,
  app,
  env,
  workloadToken,
  acceptEnforce = false,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  operationResilience = {},
  fetchImpl = globalThis.fetch,
}) {
  if (!baseAddress || !org || !app || !env || !workloadToken) {
    throw new TypeError('baseAddress, org, app, env and workloadToken are required');
  }
  const base = scopeBase(baseAddress, org, app, env);

  async function postJson(path, body, extraHeaders = {}) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), Math.min(Math.max(100, timeoutMs), 30_000));
    try {
      const res = await fetchImpl(`${base}${path}`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${workloadToken}`,
          'Content-Type': 'application/json',
          Accept: 'application/json',
          ...extraHeaders,
        },
        body: JSON.stringify(body),
        signal: controller.signal,
      });
      const text = await res.text();
      let json = null;
      try { json = text ? JSON.parse(text) : null; } catch { json = null; }
      return { ok: res.ok, status: res.status, data: json };
    } finally {
      clearTimeout(timer);
    }
  }

  const nonEmpty = v => typeof v === 'string' && v.length > 0;
  const refusedFormat = () => Promise.resolve({ ok: false, status: 400, data: null, code: 'web-presence-format' });

  // One call with the answer checked against the contract: `valid(data)` false on a 2xx is 502 invalid-response; never throws for the network.
  async function call(method, path, body, valid) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), Math.min(Math.max(100, timeoutMs), 30_000));
    try {
      const headers = { Authorization: `Bearer ${workloadToken}`, Accept: 'application/json' };
      if (body !== undefined) headers['Content-Type'] = 'application/json';
      const res = await fetchImpl(`${base}${path}`, {
        method, headers, body: body === undefined ? undefined : JSON.stringify(body), redirect: 'manual', signal: controller.signal,
      });
      const text = await res.text();
      let data = null;
      try { data = text ? JSON.parse(text) : null; } catch { data = null; }
      if (res.ok) {
        if (valid && !(data && typeof data === 'object' && valid(data))) return { ok: false, status: 502, data: null, code: 'invalid-response' };
        return { ok: true, status: res.status, data };
      }
      return { ok: false, status: res.status, data, code: typeof data?.code === 'string' ? data.code : (typeof data?.error === 'string' ? data.error : undefined) };
    } catch (err) {
      return { ok: false, status: 0, data: null, outcome: err?.name === 'AbortError' ? 'timeout' : 'error' };
    } finally {
      clearTimeout(timer);
    }
  }

  return {
    /** Relays a browser CSP report (report-uri or Reporting API) to Sentomaru without logging PII. */
    async relayCspReport(rawReportBody, contentType = 'application/csp-report') {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), Math.min(Math.max(100, timeoutMs), 10_000));
      try {
        const res = await fetchImpl(`${base}/web/csp-reports`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${workloadToken}`, 'Content-Type': contentType },
          body: typeof rawReportBody === 'string' ? rawReportBody : JSON.stringify(rawReportBody),
          signal: controller.signal,
        });
        return { ok: res.ok, status: res.status };
      } catch {
        return { ok: false, status: 0, outcome: 'error' };
      } finally {
        clearTimeout(timer);
      }
    },

    /**
     * Evaluates web signals against the active Web Policy.
     * Supports per-operation `resilienceMode` (`'fail-open'` default, or `'fail-closed'` for critical ops like signing/PIX).
     */
    async evaluateWebPolicy(operation, signals, { resilienceMode, asn, presence } = {}) {
      const mode = resilienceMode ?? operationResilience[operation] ?? 'fail-open';
      try {
        // #626: the presence member exists only in contract v2, so a call carrying it goes as v2 (build it with buildPresenceAssertion).
        const contractV2 = acceptEnforce || Boolean(presence);
        const headers = contractV2 ? { 'Sentomaru-Web-Contract': '2' } : {};
        // w191: `asn` (from edgeAsn) exists only in contract v2; a v1 call, or a value out of range, sends the body of before.
        const body = { operation, signals };
        if (contractV2 && validAsn(asn)) body.asn = asn;
        if (presence) body.presence = presence;
        const res = await postJson('/web/evaluations', body, headers);
        if (!res.ok || !res.data) {
          const outcome = res.status > 0 ? 'http_error' : 'error';
          return { outcome, status: res.status, requiresStepUp: mode === 'fail-closed', failClosedTriggered: mode === 'fail-closed', response: null };
        }
        // Same rule as Sentomaru.AspNetCore (contracts/web/web-evaluation-v2.md): the advisory shadow shape is always valid; the enforced shape
        // (advisory false, mode enforce, a step_up challenge) only to a call that asked for v2. Any other 2xx is not this contract and is not handed on.
        const enforced = isEnforcedAnswer(res.data);
        if (!(isAdvisoryAnswer(res.data) || (headers['Sentomaru-Web-Contract'] === '2' && enforced))) {
          return { outcome: 'invalid_response', status: 502, requiresStepUp: mode === 'fail-closed', failClosedTriggered: mode === 'fail-closed', response: null };
        }
        return {
          outcome: enforced ? 'enforced' : '200',
          status: res.status,
          requiresStepUp: enforced,
          failClosedTriggered: false,
          response: res.data,
        };
      } catch (err) {
        const outcome = err?.name === 'AbortError' ? 'timeout' : 'error';
        return { outcome, status: 0, requiresStepUp: mode === 'fail-closed', failClosedTriggered: mode === 'fail-closed', response: null };
      }
    },

    registerWebSessionKey(payload) {
      return postJson('/web/session-keys', payload);
    },

    async deleteWebSessionKey(sessionRef) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), Math.min(Math.max(100, timeoutMs), 30_000));
      try {
        const res = await fetchImpl(`${base}/web/session-keys/${encodeURIComponent(sessionRef)}`, {
          method: 'DELETE',
          headers: { Authorization: `Bearer ${workloadToken}` },
          redirect: 'manual',
          signal: controller.signal,
        });
        return { ok: res.ok, status: res.status };
      } catch (err) {
        return { ok: false, status: 0, outcome: err?.name === 'AbortError' ? 'timeout' : 'error' };
      } finally {
        clearTimeout(timer);
      }
    },

    issueWebSessionNonce(sessionRef) {
      return postJson('/web/session-nonces', { sessionRef });
    },

    checkWebSessionProof(payload) {
      return postJson('/web/session-proofs', payload);
    },

    // ---- Transactional presence (#626, contracts/web/web-presence-v1.md section 5). Off at the server until SENTOMARU_WEB_PRESENCE_ENABLED: 404 web-presence-off.
    // A body the route would refuse for format is not sent ({ ok: false, status: 400, code: 'web-presence-format' }); an answer out of contract is
    // { ok: false, status: 502, code: 'invalid-response' }; a network failure is status 0 with outcome 'timeout' or 'error'.

    /** POST web/presence-credentials/challenges: the 32-byte registration challenge for navigator.credentials.create. */
    createPresenceRegistrationChallenge(subjectRef) {
      if (!isValidPresenceRef(subjectRef)) return refusedFormat();
      return call('POST', '/web/presence-credentials/challenges', { subjectRef },
        d => canonicalBase64Url(d.challenge, 32) && d.expiresInSeconds > 0);
    },

    /** POST web/presence-credentials: the creation ceremony plus the backend's OWN origins. "registered" or "same"; a refused ceremony is 422 with the server's slug in `reason`. */
    async registerPresenceCredential(request) {
      if (!validPresenceRegistration(request)) return refusedFormat();
      const { subjectRef, rpId, origins, clientDataJson, attestationObject, credentialId } = request;
      const res = await call('POST', '/web/presence-credentials', { subjectRef, rpId, origins, clientDataJson, attestationObject, credentialId },
        d => d.outcome === 'registered' || d.outcome === 'same');
      if (res.status === 422) {
        // The 422 of this route names its slug `reason` (contract section 4).
        const code = typeof res.data?.code === 'string' && res.data.code ? res.data.code : 'web-presence-registration-refused';
        return { ...res, code, reason: typeof res.data?.reason === 'string' ? res.data.reason : undefined };
      }
      return res;
    },

    /** POST web/presence-credentials/status: how many active credentials the account has and when one was last used. */
    getPresenceCredentialStatus(subjectRef) {
      if (!isValidPresenceRef(subjectRef)) return refusedFormat();
      return call('POST', '/web/presence-credentials/status', { subjectRef }, d => Number.isInteger(d.registered) && d.registered >= 0);
    },

    /** DELETE web/presence-credentials/{subjectRef}: `data.deleted` is how many were revoked. */
    revokePresenceCredentials(subjectRef) {
      if (!isValidPresenceRef(subjectRef)) return refusedFormat();
      return call('DELETE', `/web/presence-credentials/${encodeURIComponent(subjectRef)}`, undefined, d => Number.isInteger(d.deleted) && d.deleted >= 0);
    },

    /** POST web/presence-challenges: the transactional challenge (32 bytes) and nonce (16 bytes) bound to this operation and payload digest. */
    createPresenceChallenge({ subjectRef, operation, operationId, payloadDigest } = {}) {
      if (!isValidPresenceRef(subjectRef) || !isValidPresenceOperation(operation) || !isValidPresenceRef(operationId) || !canonicalBase64Url(payloadDigest, 32)) {
        return refusedFormat();
      }
      return call('POST', '/web/presence-challenges', { subjectRef, operation, operationId, payloadDigest },
        d => canonicalBase64Url(d.challenge, 32) && canonicalBase64Url(d.nonce, 16) && d.expiresInSeconds > 0);
    },

    // ---- DBSC (#603/#631, contracts/web/web-dbsc-v1.md). Advisory: none of these answers is a decision.

    /** POST web/dbsc/challenges: one-use challenge for the Secure-Session-Registration or Secure-Session-Challenge header. */
    issueDbscChallenge(sessionRef) {
      if (!nonEmpty(sessionRef)) throw new TypeError('sessionRef is required');
      return call('POST', '/web/dbsc/challenges', { sessionRef }, d => d.advisory === true && nonEmpty(d.challenge) && nonEmpty(d.expiresAt));
    },

    /** POST web/dbsc/registrations: the registration JWT the browser sent and the URL the backend received it on. "registered", "same" or "refused". */
    registerDbscSession({ sessionRef, jwt, audience } = {}) {
      if (!nonEmpty(sessionRef) || !nonEmpty(jwt) || !nonEmpty(audience)) throw new TypeError('sessionRef, jwt and audience are required');
      return call('POST', '/web/dbsc/registrations', { sessionRef, jwt, audience },
        d => d.advisory === true && ['registered', 'same', 'refused'].includes(d.state));
    },

    /** DELETE web/dbsc/sessions/{sessionRef}. */
    deleteDbscSession(sessionRef) {
      if (!nonEmpty(sessionRef) || sessionRef === '.' || sessionRef === '..') throw new TypeError('sessionRef is required');
      return call('DELETE', `/web/dbsc/sessions/${encodeURIComponent(sessionRef)}`, undefined, null);
    },

    /**
     * POST web/dbsc/refreshes: the refresh JWT. `networkChanged` is only the backend's own comparison of this request's address or ASN with the
     * session's (never the address); null or absent is left out. `data.signals` feeds dbscSignalPairs / dbscWebSignals (empty while the server switch is off).
     */
    refreshDbscSession({ sessionRef, jwt, audience, networkChanged } = {}) {
      if (!nonEmpty(sessionRef) || !nonEmpty(jwt) || !nonEmpty(audience)) throw new TypeError('sessionRef, jwt and audience are required');
      const body = { sessionRef, jwt, audience };
      if (typeof networkChanged === 'boolean') body.networkChanged = networkChanged;
      return call('POST', '/web/dbsc/refreshes', body, d => d.advisory === true && (d.state === 'verified' || d.state === 'refused'));
    },

    /** Submits a web login/PIX fraud evaluation (supports optional display-only subjectLabel from 0291). */
    async reportWebLoginFraud({ subjectId, subjectLabel, operation, tenantId, browserClass = 'web', challengeResult, sessionSignals, transactionId, antiAtoSignals, dbscRefresh }) {
      const body = {
        deviceId: webDeviceId(tenantId, subjectId, browserClass),
        subjectId,
        context: { platform: 'web', operation },
      };
      if (subjectLabel) body.subjectLabel = String(subjectLabel).trim();
      if (transactionId) body.transactionId = transactionId;
      if (sessionSignals) body.sessionSignals = sessionSignals;
      if (challengeResult) body.webSignals = { challengeResult };
      // #608: Anti-ATO members (contract v1.2), filtered; see antiAtoWebSignals, leakedCredentialSignal and edgeWebSignals.
      const antiAto = antiAtoWebSignals(antiAtoSignals);
      if (antiAto) body.webSignals = { ...(body.webSignals ?? {}), ...antiAto };
      // W-B04 (fraud contract v1.3): the two DBSC signals of a web/dbsc/refreshes answer; UNKNOWN or missing is left out.
      const dbsc = dbscWebSignals(dbscRefresh);
      if (dbsc) body.webSignals = { ...(body.webSignals ?? {}), ...dbsc };
      try {
        return await postJson('/fraud/evaluate', body);
      } catch {
        return { ok: false, status: 0, data: null };
      }
    },
  };
}

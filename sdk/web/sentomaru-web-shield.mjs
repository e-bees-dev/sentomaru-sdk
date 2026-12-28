// w241: createSentomaruShield, one call that turns on the browser side of the web channel for one API origin. Each protection is a function the page imports
// (`signing`, `loginChallenge`, `stepUp`, `automationHint`, `domGuard`), so a bundler leaves out the ones it does not use.
//
// The browser measures, signs and answers. Counting and deciding stay in the server: nothing here allows, blocks or trusts anything by itself, and any script running
// in the page's origin can ask for the same signatures and assertions.
//
// Server side: contracts/web/web-shield-routes-v1.md (the routes under `basePath`) and contracts/web/web-login-challenge-v1.md.
//
// Rules kept by every transport (fetch, Angular, axios):
// - only requests to `apiOrigin` are touched; everything else goes through as it came;
// - a request is repeated at most once per protection, with the same bytes;
// - a request body lives in memory for the time of that request and its repetition, is never stored, and never appears in an event or an error;
// - a wrong configuration throws at start; after that, a failure of this module never holds a request that is not on a protected route.

import { encodeFormData, normalizeBodyBytes, signRequest, SentomaruSigningError } from './sentomaru-web-signer.mjs';
import { DEFAULT_DATABASE, forgetSessionKey, indexedDbKeyStore, loadOrCreateSessionKey, matchSignedRoute } from './sentomaru-web-session.mjs';
import { createPresenceCredential, getPresenceAssertion, SentomaruPresenceError } from './sentomaru-web-presence.mjs';
import { createDomGuard } from './sentomaru-dom-guard.mjs';
import { createWorkSolver } from './sentomaru-web-work.mjs';

export { ptBR, en, es } from './sentomaru-web-shield-messages.mjs';
export { SentomaruSigningError } from './sentomaru-web-signer.mjs';
export { SentomaruPresenceError } from './sentomaru-web-presence.mjs';

/** A route of the shield answered something other than success, or something out of its contract. `code` is the server's code when it sent one. */
export class SentomaruShieldError extends Error {
  constructor(code, status = 0, detail) { super(`Sentomaru shield: ${code}${detail ? `: ${detail}` : ''}`); this.name = 'SentomaruShieldError'; this.code = code; this.status = status; }
}

const INFO = ['session-key-not-registered', 'login-challenge-started', 'login-challenge-solved', 'step-up-started', 'step-up-completed', 'worker-unavailable'];
/** A wrong configuration stops here, when the shield is created: a route the page believes protected never goes out unprotected. The text never quotes a value. */
const misconfigured = detail => { throw new SentomaruShieldError('config-invalid', 0, detail); };
const optionalFunction = (value, name) => { if (value !== undefined && typeof value !== 'function') misconfigured(`${name} must be a function`); };
const CODE = /^[a-z0-9-]{1,64}$/;
const codeOf = (error, fallback) => (typeof error?.code === 'string' && CODE.test(error.code) ? error.code : fallback);
const isObject = value => typeof value === 'object' && value !== null && !Array.isArray(value);

/** Runs `work(signal)` and gives up after `ms` or when `outer` aborts. The signal it gives is aborted in both cases. */
async function withDeadline(ms, outer, work) {
  const controller = new AbortController();
  let timer, onAbort;
  const limit = new Promise((_, reject) => {
    const stop = reason => { reject(reason); controller.abort(reason); };
    timer = setTimeout(() => stop(new SentomaruShieldError('timeout')), ms);
    onAbort = () => stop(outer.reason);
    if (outer?.aborted) onAbort(); else outer?.addEventListener('abort', onAbort);
  });
  try {
    return await Promise.race([limit, work(controller.signal)]);
  } finally {
    clearTimeout(timer);
    outer?.removeEventListener('abort', onAbort);
  }
}

/** What the browser resolves a relative address against: `<base href>` counts, so this is not `location.href`. Read at each use, because a page can change it. */
const pageBase = fallback => globalThis.document?.baseURI ?? globalThis.location?.href ?? fallback;

const LOCK_WAIT_MS = 2000;
const positive = (value, fallback) => (Number.isFinite(value) && value > 0 ? value : fallback);

// ---------------------------------------------------------------------------------------------------------------------------------------------------- features

/**
 * Session key and request signature of the listed routes. The key is a non-extractable P-256 pair in IndexedDB; its public half is registered for the session at the
 * first signed request, by `shield.session.start()` after the login, or at once when a login route of `loginChallenge` is accepted. The backend accepts a key only near a
 * login: when it asks for a new one, the page gets the event `session-key-login-required`, and nothing is tried again until the next signed request or login.
 * When a signature is not possible within `timeoutMs`, the request is NOT sent (`failClosed`, the default) and the caller gets a SentomaruSigningError. A route with
 * `failClosed: false` is sent without the proof, and the page is told by the event `sent-unsigned`. Both can be set per route.
 */
export function signing({ routes, failClosed = true, timeoutMs = 10_000, database, store, subtle } = {}) {
  return {
    name: 'signing',
    install(ctx) {
      const rules = ctx.rules(routes, 'signing');
      ctx.signedRules = rules;
      const crypto = () => subtle ?? globalThis.crypto.subtle;
      let keyStore, key, registration;
      const storage = () => (keyStore ??= store ?? indexedDbKeyStore(database ? { database } : {}));
      // The stored key is of the whole profile: two shields, or two tabs, that find none at the same time would each make one, and the backend takes only the first. Without
      // Web Locks, when the browser refuses the lock, or after 2 s behind another holder, the work goes on without the turn: a rare second key is better than no signature.
      const inTurn = async work => {
        const locks = globalThis.navigator?.locks;
        if (typeof locks?.request !== 'function') return work();
        const waiting = new AbortController();
        const timer = setTimeout(() => waiting.abort(), LOCK_WAIT_MS);
        let started = false;
        try {
          return await locks.request(`sentomaru-web-shield:${database || DEFAULT_DATABASE}`, { signal: waiting.signal }, () => { started = true; clearTimeout(timer); return work(); });
        } catch (error) {
          if (started) throw error; // of the work, which never runs twice
          return work();
        } finally {
          clearTimeout(timer);
        }
      };
      const readKey = () => loadOrCreateSessionKey({ store: storage(), subtle: crypto() });
      const loadKey = () => (key ??= inTurn(readKey).catch(error => { key = undefined; throw error; }));
      /** Deletes the stored key only while it is still `keyId`: another shield may have put a new one there. */
      const dropKey = keyId => inTurn(async () => { if ((await readKey()).keyId === keyId) await forgetSessionKey({ store: storage() }); });
      // Shared by the requests that wait for it, so it has its own limit and not the signal of one of them.
      const register = () => {
        if (registration) return registration;
        let used = loadKey();
        const mine = withDeadline(10_000, undefined, async signal => {
          // keepalive: a page that leaves right after the login does not cut the registration.
          const offer = ({ keyId, publicKey }) => ctx.call('/session/key', { body: { keyId, publicKey }, signal, keepalive: ctx.apiOrigin === ctx.pageOrigin });
          const first = await used;
          try {
            await offer(first);
          } catch (error) {
            // Refused for being another key: another shield may have changed the stored one since this one read it. That one is offered, once.
            if (error?.code !== 'session-key-login-required') throw error;
            const stored = await inTurn(readKey);
            if (stored.keyId === first.keyId) throw error;
            const current = Promise.resolve(stored);
            if (key === used) key = current;
            used = current;
            await offer(stored);
          }
        }).catch(async error => {
          // A later login may have started another registration: that one stays.
          if (registration === mine) registration = undefined;
          // The account's fourth key took the place of this one: it never proves again. The next login makes another.
          if (error?.code === 'session-key-replaced' && key === used) { key = undefined; await dropKey((await used).keyId); }
          throw error;
        });
        return (registration = mine);
      };
      /** After a login the session is another one, so what was registered before says nothing. */
      const registerAgain = () => { registration = undefined; return register(); };
      // One registration may be awaited by several requests: its error is told once.
      const told = new WeakSet();
      const tellLoginRequired = error => {
        if (error?.code !== 'session-key-login-required' || told.has(error)) return false;
        told.add(error);
        ctx.emit('session-key-login-required', {});
        return true;
      };
      ctx.loginAccepted = () => {
        registerAgain().catch(error => { if (!tellLoginRequired(error)) ctx.emit('session-key-not-registered', { reason: codeOf(error, 'signing-failed') }); });
      };

      /** The key and a nonce for it. The key is read after the registration, which may have changed it. */
      const keyAndNonce = async signal => {
        const ask = async () => {
          const { keyPair, keyId } = await loadKey();
          return { keyPair, keyId, nonce: (await ctx.call('/session/nonce', { body: { keyId }, signal }))?.nonce };
        };
        const known = register();
        await known;
        try {
          return await ask();
        } catch (error) {
          // The backend has a new session and does not know this key yet.
          if (error?.code !== 'session-key-unregistered') throw error;
          if (registration === known) registration = undefined;
          await register();
          return ask();
        }
      };

      const signed = {
        match: exchange => rules.find(rule => ctx.matches(rule, exchange)),
        async prepare(exchange, rule) {
          try {
            return await withDeadline(positive(rule.timeoutMs, positive(timeoutMs, 10_000)), exchange.signal, async signal => {
              const { bytes } = await exchange.encode();
              const { keyPair, keyId, nonce } = await keyAndNonce(signal);
              return await signRequest({ keyPair, keyId, nonce, method: exchange.method, url: exchange.url, body: bytes, subtle: crypto() });
            });
          } catch (error) {
            if (exchange.signal?.aborted) throw exchange.signal.reason;
            const reason = codeOf(error, 'signing-failed');
            if ((rule.failClosed ?? failClosed) === false) {
              ctx.emit('sent-unsigned', { route: rule.label, reason });
              tellLoginRequired(error);
              return {};
            }
            ctx.emit('signing-failed', { route: rule.label, reason });
            tellLoginRequired(error);
            // The original error is not attached: it may come from the page's own body or store.
            throw new SentomaruSigningError(error instanceof SentomaruSigningError ? error.code : 'signing-failed', `the request was not sent: ${reason}`);
          }
        },
        api: {
          session: {
            async start() {
              try { await registerAgain(); } catch (error) { tellLoginRequired(error); throw error; }
            },
            /** Local only: a page cannot delete the key of a session, because whoever stole the cookie could too. The backend does it when it ends the session. */
            async end({ forgetKey = false } = {}) {
              registration = undefined;
              if (forgetKey) { key = undefined; await inTurn(() => forgetSessionKey({ store: storage() })); }
            },
          },
        },
      };
      /** The proof of one of the shield's own calls, under the same rules as a listed route. */
      ctx.signOwn = signed.prepare;
      return signed;
    },
  };
}

const LOGIN_HEADER = 'X-Sentomaru-Login-Challenge';
const ANSWER = /^[A-Za-z0-9._~+/=:-]{1,3072}$/;
const within = (value, low, high) => Number.isInteger(value) && value >= low && value <= high;

/** The challenge of a 403 body, or null when it is not one a v1 reader answers (contracts/web/web-login-challenge-v1.md section 1). */
function readLoginChallenge(status, body) {
  const challenge = status === 403 && body?.code === 'login-challenge-required' ? body.challenge : null;
  if (!isObject(challenge) || challenge.v !== 1 || typeof challenge.id !== 'string' || !/^[A-Za-z0-9_-]{16,128}$/.test(challenge.id)
    || !within(challenge.expiresInSeconds, 30, 600)) return null;
  if (challenge.kind === 'work') return within(challenge.work?.bits, 8, 20) ? challenge : null;
  if (challenge.kind !== 'external' || !isObject(challenge.external) || !/^[a-z0-9-]{1,32}$/.test(challenge.external.provider ?? '')) return null;
  const { siteKey } = challenge.external;
  return siteKey === undefined || (typeof siteKey === 'string' && /^[\x21-\x7e]{1,256}$/.test(siteKey)) ? challenge : null;
}

/**
 * Answers the login challenge of the listed login routes and repeats the login once. `work` is solved here; `external` needs `external: { provider: fn }`, a
 * function of the page that returns the provider's token. The two are never exchanged. The event `login-challenge-started` carries `cancel()`: the page then gets the
 * server's 403. `worker` is the address of `sentomaru-web-work-worker.mjs` on the page's origin; without it the work runs in slices of up to 8 ms.
 */
export function loginChallenge({ routes, external = {}, worker, timeoutMs = 60_000 } = {}) {
  return {
    name: 'loginChallenge',
    install(ctx) {
      const rules = ctx.rules(routes, 'loginChallenge');
      if (!isObject(external)) misconfigured('loginChallenge: external must be an object');
      for (const ask of Object.values(external)) optionalFunction(ask, 'loginChallenge: each provider of external');
      let solveWork;
      return {
        match: exchange => rules.find(rule => ctx.matches(rule, exchange)),
        accepted() { ctx.loginAccepted?.(); },
        statuses: [403, 429],
        async react(exchange, rule, { status, body, header }, again) {
          const route = rule.label;
          if (status === 429 && body?.code === 'login-throttled') {
            const seconds = Number(header('Retry-After') ?? body.retryAfterSeconds);
            ctx.emit('login-throttled', { route, ...(within(seconds, 0, 86_400) ? { retryAfterSeconds: seconds } : {}) });
            return null;
          }
          if (status !== 403 || body?.code !== 'login-challenge-required') return null;
          const failed = reason => { ctx.emit('login-challenge-failed', { route, reason }); return null; };
          if (again) return failed('refused');
          const challenge = readLoginChallenge(status, body);
          if (!challenge) return failed('unsupported');
          const provider = challenge.external?.provider;
          const ask = challenge.kind === 'external' && Object.hasOwn(external, provider) ? external[provider] : null;
          if (challenge.kind === 'external' && typeof ask !== 'function') return failed('unsupported');

          const page = new AbortController();
          const follow = () => page.abort();
          if (exchange.signal?.aborted) follow(); else exchange.signal?.addEventListener('abort', follow);
          ctx.emit('login-challenge-started', { route, kind: challenge.kind, cancel: () => page.abort() });
          let answer = null, reason = 'unsolved';
          try {
            answer = await withDeadline(Math.min(positive(rule.timeoutMs, positive(timeoutMs, 60_000)), challenge.expiresInSeconds * 1000), page.signal, inner => {
              if (ask) return ask({ siteKey: challenge.external.siteKey, signal: inner });
              solveWork ??= createWorkSolver({ worker, onWorkerUnavailable: () => ctx.emit('worker-unavailable', {}) });
              return solveWork({ id: challenge.id, bits: challenge.work.bits, signal: inner });
            });
          } catch (error) {
            if (exchange.signal?.aborted) throw exchange.signal.reason;
            reason = page.signal.aborted ? 'cancelled' : error instanceof SentomaruShieldError ? 'timeout' : 'unsolved';
          } finally {
            exchange.signal?.removeEventListener('abort', follow);
          }
          if (typeof answer !== 'string' || !ANSWER.test(answer)) return failed(reason);
          ctx.emit('login-challenge-solved', { route });
          return { [LOGIN_HEADER]: `v1.${challenge.id}.${answer}` };
        },
      };
    },
  };
}

const STEP_ID = /^[A-Za-z0-9_-]{16,128}$/;
const isStepUp = (status, body) => status === 401 && body?.code === 'challenge-required' && body.challengeKind === 'step_up';
const B64URL_TO_BYTES = text => Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));

/**
 * The extra confirmation of a web policy (`401 challenge-required`, `step_up`) by passkey, and the presence with receipt.
 * The passkey signs a challenge bound to the summary THE SERVER made of the held request; the SDK computes the binding again and refuses before the prompt when it
 * does not match. Cancelling never falls to a weaker way: `otherFactor` is asked only when this browser or this account has no passkey. A passkey is never created here:
 * registration is `shield.presence.register()`, by an explicit act of the person. `review({ operation, text })` shows the server's text before the prompt.
 * `reauthenticate({ signal })` is asked only by `presence.register()`, for the first passkey of an account, when the backend wants the person to prove who they are: it returns the text the backend's own hook
 * checks (a password, a code, a single-use token). It goes in the body of that one call, and never into an event or an error.
 * `routes` defaults to the signed routes; an empty list leaves only `shield.presence`.
 */
export function stepUp({ routes, review, otherFactor, reauthenticate, timeoutMs = 120_000 } = {}) {
  return {
    name: 'stepUp',
    install(ctx) {
      // An empty list keeps the presence and answers no step-up.
      const own = routes === undefined ? null : Array.isArray(routes) && routes.length === 0 ? [] : ctx.rules(routes, 'stepUp');
      optionalFunction(review, 'stepUp: review');
      optionalFunction(otherFactor, 'stepUp: otherFactor');
      optionalFunction(reauthenticate, 'stepUp: reauthenticate');
      const limit = positive(timeoutMs, 120_000);

      /** The ceremony over a challenge of the backend: `{ presence, text }`. */
      const approveChallenge = async (issued, operation, show, signal) => {
        if (!isObject(issued) || typeof issued.payload !== 'string' || !Array.isArray(issued.allowCredentialIds)) throw new SentomaruShieldError('malformed-response');
        if (operation !== undefined && issued.operation !== operation) throw new SentomaruPresenceError('challenge-mismatch', 'the challenge is for another operation');
        if (issued.allowCredentialIds.length === 0) throw new SentomaruShieldError('passkey-missing');
        const { scope, subjectRef, operationId, nonce, payload } = issued;
        if (show && await show({ operation: issued.operation, text: payload, signal }) !== true) throw new SentomaruPresenceError('aborted', 'not approved on the page');
        signal.throwIfAborted();
        const assertion = await getPresenceAssertion({
          challenge: issued.challenge, rpId: issued.rpId, allowCredentialIds: issued.allowCredentialIds, userVerification: 'required', timeout: 60_000, signal,
          binding: { scope, subjectRef, operation: issued.operation, operationId, nonce, payload },
        });
        const { credentialId, clientDataJson, authenticatorData, signature } = assertion;
        return { presence: { operationId, nonce, credentialId, clientDataJson, authenticatorData, signature }, text: payload };
      };
      /** Fulfils one step-up with a passkey of the account. */
      const confirm = async (id, operation, signal) => {
        const { presence } = await approveChallenge(await ctx.call('/step-up/challenge', { body: { id }, signal }), operation, review, signal);
        await ctx.call('/step-up/complete', { body: { id, presence }, signal });
      };

      /** Asks the page for the reauthentication. The page's own error is not passed on: it may quote what the person typed. */
      const askReauthentication = async signal => {
        let given;
        try { given = await reauthenticate({ signal }); } catch { signal.throwIfAborted(); throw new SentomaruShieldError('passkey-reauth-failed'); }
        if (typeof given !== 'string' || given.length === 0) throw new SentomaruPresenceError('aborted', 'the reauthentication was not completed');
        if (given.length > 1024) throw new SentomaruShieldError('passkey-reauth-failed');
        return given;
      };

      /** The registration data, after whatever the backend asks of the person: each thing is asked once, and only the backend says what is missing. */
      const openRegistration = async (replace, step) => {
        // The step-up is bound to the bytes of the body: with this, another copy of the cookie cannot spend the approval of this page.
        const attempt = btoa(String.fromCharCode(...globalThis.crypto.getRandomValues(new Uint8Array(16)))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
        const body = { replace, attempt };
        let confirmed = false;
        for (;;) {
          const answer = await step(signal => ctx.request('/presence/registration', { body, signal, sign: true }));
          if (answer.ok) return answer.json;
          if (isStepUp(answer.status, answer.json)) {
            if (confirmed) throw new SentomaruShieldError('step-up-refused', answer.status);
            const id = answer.json.stepUp?.id;
            if (typeof id !== 'string' || !STEP_ID.test(id)) throw new SentomaruShieldError('step-up-unavailable', answer.status);
            await step(signal => confirm(id, replace ? 'passkey_replace' : 'passkey_add', signal));
            confirmed = true;
          } else if (answer.json?.code === 'passkey-reauth-required' && reauthenticate && body.reauth === undefined) {
            body.reauth = await step(askReauthentication);
          } else throw ctx.refusal(answer);
        }
      };
      const noPasskey = error => error?.code === 'passkey-missing' || (error instanceof SentomaruPresenceError && error.code === 'unsupported');

      return {
        check() { if (!own && !ctx.signedRules) misconfigured('stepUp: without signing it needs routes; an empty list leaves only the presence'); },
        match: exchange => (own ?? ctx.signedRules).find(rule => ctx.matches(rule, exchange)),
        statuses: [401],
        async react(exchange, rule, { status, body }, again) {
          if (!isStepUp(status, body)) return null;
          const route = rule.label;
          const id = body.stepUp?.id;
          const operation = typeof body.operation === 'string' ? body.operation : undefined;
          if (again) { ctx.emit('step-up-failed', { route, reason: 'refused' }); return null; }
          // The adapter offers no id when it cannot recognise the repeated request (no session, multipart): asking the person would never pay off.
          if (typeof id !== 'string' || !STEP_ID.test(id)) { ctx.emit('step-up-unavailable', { route }); return null; }
          ctx.emit('step-up-started', { route });
          try {
            await withDeadline(limit, exchange.signal, async signal => {
              try {
                await confirm(id, operation, signal);
              } catch (error) {
                if (!noPasskey(error)) throw error;
                if (typeof otherFactor !== 'function') throw new SentomaruShieldError('passkey-missing');
                if (await otherFactor({ id, operation, signal }) !== true) throw new SentomaruPresenceError('aborted', 'the other factor was not completed');
              }
            });
          } catch (error) {
            if (exchange.signal?.aborted) throw exchange.signal.reason;
            const code = codeOf(error, 'failed');
            if (code === 'passkey-missing') ctx.emit('passkey-missing', { route });
            // The backend has no summary for this route: there is nothing for the person to approve.
            else if (code === 'step-up-summary-missing') ctx.emit('step-up-unavailable', { route, reason: code });
            else ctx.emit(code === 'aborted' || code === 'not-allowed' ? 'step-up-cancelled' : 'step-up-failed', { route, reason: code });
            return null;
          }
          ctx.emit('step-up-completed', { route });
          return {};
        },
        api: {
          presence: {
            /** `{ presence, text }` for one operation: put `presence` in the body of the request that executes it. */
            approve: ({ operation, input, review: show = review, signal }) => withDeadline(limit, signal, async inner =>
              approveChallenge(await ctx.call('/presence/challenge', { body: { operation, input }, signal: inner }), operation, show, inner)),
            /** How many passkeys the account has: `{ registered }`. */
            status: ({ signal } = {}) => withDeadline(limit, signal, inner => ctx.call('/presence/credentials', { method: 'GET', signal: inner })),
            /**
             * Creates a passkey for the account. Call it only from an explicit act of the person. Both calls are signed when `signing` is on. The backend may ask for an existing passkey
             * or for `reauthenticate` first; each act of the person has its own `timeoutMs`.
             */
            async register({ replace = false, signal } = {}) {
              const step = work => withDeadline(limit, signal, work);
              const issued = await openRegistration(replace === true, step);
              if (!isObject(issued) || typeof issued.userHandle !== 'string' || typeof issued.registrationId !== 'string') throw new SentomaruShieldError('malformed-response');
              const { challenge, rpId, rpName, userHandle, userName, userDisplayName, excludeCredentialIds } = issued;
              const credential = await step(inner => createPresenceCredential({
                challenge, rpId, rpName, userName, userDisplayName, userHandle: B64URL_TO_BYTES(userHandle), excludeCredentialIds, timeout: 60_000, signal: inner,
              }));
              return step(inner => ctx.call('/presence/credentials', { body: { registrationId: issued.registrationId, ...credential, replace: replace === true }, signal: inner, sign: true }));
            },
          },
        },
      };
    },
  };
}

/**
 * Tells the backend what the browser says about itself: `Sentomaru-Client-Automation: 1` when `navigator.webdriver` is true, `0` otherwise. A tool can hide it, so `0` clears nothing: it can only add suspicion.
 */
export function automationHint() {
  return {
    name: 'automationHint',
    install: () => ({ match: () => true, headers: () => ({ 'Sentomaru-Client-Automation': globalThis.navigator?.webdriver ? '1' : '0' }) }),
  };
}

const REPORT_ORIGIN = /^(https?|wss?):\/\/[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?$/;
const REPORT_ROWS = 50;
const REPORT_BYTES = 4096;

/**
 * Watches the page for elements and requests to origins outside `allowedOrigins`, and reports each combination of kind, tag and origin once per page. Never a field value, a path, a
 * query or a cookie. It observes and blocks nothing. Opt-in: importing it is the decision, and using it with real visitors is a privacy decision of the page's owner.
 */
export function domGuard({ allowedOrigins = [], allowInlineScripts = true, watchNetwork = true, delayMs = 400 } = {}) {
  return {
    name: 'domGuard',
    install(ctx) {
      const pending = [];
      let timer;
      const send = async () => {
        clearTimeout(timer);
        timer = undefined;
        const violations = [];
        while (pending.length > 0 && violations.length < REPORT_ROWS) {
          violations.push(pending[0]);
          if (JSON.stringify({ schema: 'sentomaru-dom-guard/1', violations }).length > REPORT_BYTES) { violations.pop(); break; }
          pending.shift();
        }
        if (violations.length === 0) return;
        try {
          await withDeadline(10_000, undefined, signal => ctx.call('/dom-guard', { body: { schema: 'sentomaru-dom-guard/1', violations }, signal, keepalive: true }));
        } catch {
          ctx.emit('dom-guard-report-failed', {});
          return;
        }
        if (pending.length > 0) schedule();
      };
      const schedule = () => { timer ??= setTimeout(send, positive(delayMs, 400)); };
      const guard = createDomGuard({
        root: globalThis.document?.documentElement ?? null, selfOrigin: ctx.pageOrigin, allowedOrigins: [ctx.apiOrigin, ...allowedOrigins], allowInlineScripts, watchNetwork,
        onViolation: ({ kind, tag, origin }) => {
          if (!REPORT_ORIGIN.test(origin)) return; // `inline`, opaque and malformed destinations name no origin
          pending.push({ kind, tag, origin }); // createDomGuard already gives each combination once
          schedule();
        },
      });
      const onHide = () => { void send(); };
      globalThis.addEventListener?.('pagehide', onHide);
      return {
        match: () => undefined,
        stop() { guard.stop(); clearTimeout(timer); globalThis.removeEventListener?.('pagehide', onHide); },
        api: { domGuard: { violations: guard.violations, flush: send } },
      };
    },
  };
}

// ------------------------------------------------------------------------------------------------------------------------------------------------------- shield

/** The body of an answer that the transport already read, in the type the page asked for. */
const textOf = async data => {
  if (typeof data === 'string') return data;
  if (data instanceof ArrayBuffer) return new TextDecoder().decode(data);
  if (typeof Blob !== 'undefined' && data instanceof Blob) return data.text();
  return JSON.stringify(data ?? null);
};
const readJson = text => { try { return JSON.parse(text); } catch { return null; } };

/** A path that `new URL` leaves as it is; another one would never be equal to the path of a request. */
const writtenAsSent = path => {
  if (typeof path !== 'string' || !path.startsWith('/')) return false;
  const fixed = path.endsWith('*') ? path.slice(0, -1) : path;
  try { return !fixed.includes('*') && new URL(fixed, 'https://path.invalid').href === `https://path.invalid${fixed}` && !/[?#]/.test(fixed); } catch { return false; }
};

const sameAddress = (a, b) => { try { return new URL(a, pageBase()).href.split('#')[0] === b.split('#')[0]; } catch { return false; } };

/**
 * See the module header. Returns `{ fetch, angular, axios, stop }` plus what each protection adds (`session`, `presence`, `domGuard`). A wrong configuration throws a
 * SentomaruShieldError `config-invalid` here, and also in `angular()` and `axios()`; after that, a failure of the shield is an event or the rejection of one request.
 */
export function createSentomaruShield({ apiOrigin, basePath = '/api/sentomaru', use = [], onEvent, messages = {}, headers, fetchImpl } = {}) {
  // Taken before domGuard wraps the page's fetch, so the shield's own calls are not reported as the page's.
  optionalFunction(fetchImpl, 'fetchImpl');
  optionalFunction(onEvent, 'onEvent');
  optionalFunction(headers, 'headers');
  const own = fetchImpl ?? globalThis.fetch.bind(globalThis);
  const pageOrigin = globalThis.location?.origin;

  const emit = (code, details) => {
    const event = { type: INFO.includes(code) ? 'info' : 'error', code, message: messages?.[code] ?? code, ...details };
    if (typeof onEvent === 'function') {
      try { onEvent(event); } catch { /* the page's own handler never breaks a request */ }
    } else if (event.type === 'error') console.warn('[sentomaru]', code, details.reason ?? '');
  };

  const origin = (() => {
    let url;
    try { url = new URL(apiOrigin === undefined ? pageOrigin : apiOrigin); } catch { /* reported below */ }
    if (!url || !/^https?:$/.test(url.protocol) || url.href !== `${url.origin}/`) misconfigured('apiOrigin must be an http or https origin, like https://api.example.com, without a path');
    return url.origin;
  })();
  if (typeof basePath !== 'string' || !/^(\/[A-Za-z0-9._~-]+)+$/.test(basePath)) misconfigured('basePath must be a path like /api/sentomaru, without a slash at the end');

  /** The page's headers for one call of the shield. A failure has a code of its own and never the original error, which can quote a value. */
  const ownHeaders = async request => {
    const result = new Headers();
    if (typeof headers === 'function') {
      try {
        const given = await headers(request) ?? {};
        for (const [name, value] of given instanceof Headers ? given : Object.entries(given)) if (value !== undefined && value !== null) result.set(name, value);
      } catch {
        throw new SentomaruShieldError('headers-failed');
      }
    }
    return result;
  };

  const ctx = {
    apiOrigin: origin,
    pageOrigin,
    emit,
    /** The rules of a list, checked: one that could never match a request is a mistake, not a rule. */
    rules(list, name) {
      if (!Array.isArray(list) || list.length === 0) misconfigured(`${name}: routes must be a list with at least one route`);
      return list.map((rule, i) => {
        const { method, path } = rule ?? {};
        if (typeof method !== 'string' || !/^(\*|[A-Za-z]+)$/.test(method)) misconfigured(`${name}: route ${i + 1} needs a method, like POST`);
        if (!(path instanceof RegExp) && !writtenAsSent(path)) misconfigured(`${name}: route ${i + 1} needs a path as the browser sends it: from /, without origin, query or fragment, and with * only at the end`);
        // Without `g` and `y`: they make a RegExp remember the last request.
        return { ...rule, path: path instanceof RegExp ? new RegExp(path.source, path.flags.replace(/[gy]/g, '')) : path, label: `${method.toUpperCase()} ${path}` };
      });
    },
    matches: (rule, { method, url }) => matchSignedRoute([rule], { method, url, origin }),
    /** One of the shield's own routes: `{ ok, status, json }`, whatever the answer. With `sign`, and `signing` on, the call carries the proof of the session key. */
    async request(path, { method = 'POST', body, signal, keepalive, sign = false } = {}) {
      const url = new URL(basePath + path, origin).href;
      const text = body === undefined ? undefined : JSON.stringify(body);
      const proof = sign && ctx.signOwn
        ? await ctx.signOwn({ method, url, signal, encode: async () => ({ bytes: new TextEncoder().encode(text ?? '') }) }, { label: `${method} ${basePath}${path}` }) : {};
      const sent = await ownHeaders({ method, path: basePath + path });
      signal?.throwIfAborted();
      sent.set('Accept', 'application/json');
      if (body !== undefined) sent.set('Content-Type', 'application/json');
      for (const [name, value] of Object.entries(proof)) sent.set(name, value);
      let response;
      try {
        response = await own(url, {
          method, signal, keepalive, cache: 'no-store', redirect: 'error', credentials: origin === pageOrigin ? 'same-origin' : 'include',
          headers: sent,
          body: text,
        });
      } catch (error) {
        if (signal?.aborted) throw signal.reason;
        throw new SentomaruShieldError('network');
      }
      return { ok: response.ok, status: response.status, json: readJson(await response.text()) };
    },
    refusal: ({ status, json }) => new SentomaruShieldError(codeOf(json, 'http-error'), status),
    /** The JSON body (or null) of a success; anything else is a SentomaruShieldError. */
    async call(path, options) {
      const answer = await ctx.request(path, options);
      if (!answer.ok) throw ctx.refusal(answer);
      return answer.json;
    },
  };

  const hooks = [];
  const api = {};
  if (!Array.isArray(use)) misconfigured('use must be a list of protections');
  for (const feature of use) {
    if (typeof feature?.install !== 'function') misconfigured('use has something that is not a protection; each one is called: signing({ ... })');
    const hook = feature.install(ctx);
    hooks.push(hook);
    Object.assign(api, hook.api);
  }
  for (const hook of hooks) hook.check?.();

  /** What applies to a request: null when nothing does. `simple` holds the headers known now; `active` the hooks that wait for something. */
  const plan = (method, url) => {
    let target;
    try { target = new URL(url, pageBase(origin)); } catch { return null; }
    if (target.origin !== origin) return null;
    const exchange = { method: method.toUpperCase(), url: target.href };
    const simple = {};
    const active = [];
    for (const hook of hooks) {
      const rule = hook.match(exchange);
      if (!rule) continue;
      if (hook.headers) Object.assign(simple, hook.headers());
      if (hook.prepare || hook.react) active.push({ hook, rule });
    }
    return { exchange, simple, active };
  };

  /** Tells the hooks that a request was accepted, before the page reads the answer. */
  const accept = (active, status) => {
    if (status >= 200 && status < 300) for (const { hook } of active) hook.accepted?.();
  };

  /**
   * A protected request does not follow a redirect: the proof and the answer of the challenge are for the address it was sent to. Where the transport follows it by
   * itself (XMLHttpRequest), the answer is refused after the fact.
   */
  const redirectRefused = active => {
    emit('redirect-refused', { route: active[0].rule.label });
    return new SentomaruShieldError('redirect-refused');
  };

  /**
   * Sends, looks at the answer and repeats when a hook has a reply for it. `send(headers)` gives `{ status, header(name), text(), result }`; `raw` is the body the
   * transport would send, turned into bytes only for a hook that asks.
   */
  const drive = async ({ exchange, simple, active }, { raw, signal, send }) => {
    let encoded;
    Object.assign(exchange, {
      signal,
      encode: () => (encoded ??= (async () => {
        const body = raw();
        if (typeof FormData !== 'undefined' && body instanceof FormData) {
          const form = await encodeFormData(body);
          return { bytes: form.bytes, replace: form };
        }
        return { bytes: await normalizeBodyBytes(body) };
      })()),
    });
    const answers = {};
    const answered = new Set();
    try {
      for (;;) {
        const headers = { ...simple, ...answers };
        for (const { hook, rule } of active) if (hook.prepare) Object.assign(headers, await hook.prepare(exchange, rule));
        const form = encoded ? (await encoded.catch(() => null))?.replace : undefined;
        const answer = await send(headers, form);
        if (![401, 403, 429].includes(answer.status)) {
          if (!answer.told) accept(active, answer.status);
          return answer.result;
        }
        // Only an answer that a protection may be waiting for is read before the page gets it.
        const type = answer.header('Content-Type');
        if (!active.some(({ hook }) => hook.statuses?.includes(answer.status)) || (type && !/json/i.test(type))) return answer.result;
        const seen = { status: answer.status, header: answer.header, body: readJson(await answer.text()) };
        let reply = null;
        for (const { hook, rule } of active) {
          try {
            reply = hook.react ? await hook.react(exchange, rule, seen, answered.has(hook)) : null;
          } catch (error) {
            if (signal?.aborted) throw error;
            reply = null; // a failure here leaves the server's answer to the page
          }
          if (answered.has(hook)) reply = null; // one repetition per protection, whatever the hook says
          if (reply) { answered.add(hook); break; }
        }
        if (!reply) return answer.result;
        Object.assign(answers, reply);
      }
    } finally {
      exchange.encode = encoded = undefined;
    }
  };

  const shieldFetch = async (input, init) => {
    const request = input instanceof Request ? new Request(input, init) : new Request(new URL(String(input), pageBase(origin)), init);
    // The page's fetch is read now, not at start: with domGuard on, a request to another origin is audited like any other of the page.
    const dispatch = fetchImpl ?? globalThis.fetch;
    const found = plan(request.method, request.url);
    if (!found) return dispatch.call(globalThis, request);
    if (found.active.length === 0) {
      for (const [name, value] of Object.entries(found.simple)) request.headers.set(name, value);
      return dispatch.call(globalThis, request);
    }
    const bodiless = request.method === 'GET' || request.method === 'HEAD';
    let bytes = new Uint8Array(await request.arrayBuffer());
    try {
      return await drive(found, {
        raw: () => bytes,
        signal: request.signal,
        async send(extra) {
          const headers = new Headers(request.headers);
          for (const [name, value] of Object.entries(extra)) headers.set(name, value);
          const follows = request.redirect === 'follow';
          // A Request made from another with any option loses the referrer, so it is given again.
          const { referrer, referrerPolicy } = request;
          const response = await dispatch.call(globalThis, new Request(request, {
            headers, referrer, referrerPolicy, redirect: follows ? 'manual' : request.redirect, ...(bodiless ? {} : { body: bytes }),
          }));
          if (follows && (response.type === 'opaqueredirect' || response.redirected)) throw redirectRefused(found.active);
          return { status: response.status, header: name => response.headers.get(name), text: () => response.clone().text(), result: response };
        },
      });
    } finally {
      bytes.fill(0);
      bytes = null;
    }
  };

  /**
   * An Angular functional interceptor: `withInterceptors([shield.angular(Observable)])`, with `import { Observable } from 'rxjs'`. Unsubscribing cancels the wait.
   */
  const angular = ObservableImpl => {
    if (typeof ObservableImpl !== 'function') misconfigured('angular() needs the Observable class of rxjs');
    return (req, next) => {
      const found = plan(req.method, req.urlWithParams ?? req.url);
      if (!found) return next(req);
      if (found.active.length === 0) return next(Object.keys(found.simple).length ? req.clone({ setHeaders: found.simple }) : req);
      return new ObservableImpl(subscriber => {
        const page = new AbortController();
        let inner;
        const follows = (req.redirect ?? 'follow') === 'follow';
        // `redirected` comes from the fetch backend. The XHR one has only the final address, and without an answer (status 0) it gives the address of the request, without `params`.
        const wentElsewhere = answer => follows && (answer?.responseType === 'opaqueredirect'
          || (answer?.redirected ?? (answer?.status !== 0 && Boolean(answer?.url) && !sameAddress(answer.url, found.exchange.url))));
        const send = (extra, form) => new Promise((resolve, reject) => {
          let over = false;
          const refuse = () => { over = true; reject(redirectRefused(found.active)); inner?.unsubscribe(); };
          const update = { setHeaders: form ? { ...extra, 'Content-Type': form.contentType } : extra };
          // An exact ArrayBuffer: HttpClient sends it untouched, and a view would be written as JSON.
          if (form) update.body = form.bytes.slice().buffer;
          if (follows) update.redirect = 'manual'; // Angular 20 and later; an older one ignores it
          inner = next(req.clone(update)).subscribe({
            // HttpEventType.Response is 4.
            next: event => {
              if (over) return;
              if (wentElsewhere(event)) { refuse(); return; }
              if (event?.type === 4) accept(found.active, event.status);
              subscriber.next(event);
            },
            complete: () => resolve({ status: 200, result: null, told: true }),
            error: error => (wentElsewhere(error) ? refuse() : resolve({
              status: error?.status ?? 0, header: name => error.headers?.get?.(name) ?? null, result: { error }, text: () => textOf(error.error),
            })),
          });
          if (page.signal.aborted || over) inner.unsubscribe();
        });
        drive({ ...found, exchange: { ...found.exchange } }, { raw: () => (typeof req.serializeBody === 'function' ? req.serializeBody() : req.body), signal: page.signal, send })
          .then(result => (result ? subscriber.error(result.error) : subscriber.complete()), error => { if (!page.signal.aborted) subscriber.error(error); });
        return () => { page.abort(); inner?.unsubscribe(); };
      });
    };
  };

  /**
   * Wraps the adapter of an axios instance (1.x): `shield.axios(instance, axios.getAdapter)`. The adapter is the last step, so the bytes signed are the ones sent.
   */
  const axios = (instance, getAdapter) => {
    const current = instance?.defaults?.adapter;
    let adapter;
    try { adapter = typeof current === 'function' ? current : getAdapter(current); } catch { /* reported below */ }
    if (typeof adapter !== 'function' || typeof instance.getUri !== 'function') misconfigured('axios() needs an axios 1.x instance and axios.getAdapter');
    instance.defaults.adapter = async config => {
      const found = plan(config.method ?? 'GET', instance.getUri(config));
      if (!found) return adapter(config);
      const base = typeof config.headers?.toJSON === 'function' ? config.headers.toJSON() : { ...config.headers };
      const outcome = await drive(found, {
        raw: () => config.data,
        signal: config.signal,
        async send(extra, form) {
          const headers = { ...base, ...extra };
          if (form) {
            for (const name of Object.keys(headers)) if (name.toLowerCase() === 'content-type') delete headers[name];
            headers['Content-Type'] = form.contentType;
          }
          const settled = response => ({
            status: response?.status ?? 0,
            header: name => response?.headers?.get?.(name) ?? response?.headers?.[name.toLowerCase()] ?? null,
            text: () => textOf(response.data),
          });
          // fetchOptions is of the fetch adapter, where a redirect not followed is an answer with status 0. XMLHttpRequest follows by itself and tells the final address.
          const follows = (config.fetchOptions?.redirect ?? 'follow') === 'follow';
          const wentElsewhere = response => (follows && response?.status === 0) || (response?.request?.responseURL && !sameAddress(response.request.responseURL, found.exchange.url));
          let outcome;
          try {
            const response = await adapter({ ...config, headers, fetchOptions: { ...config.fetchOptions, ...(follows ? { redirect: 'manual' } : {}) }, ...(form ? { data: form.bytes.slice().buffer } : {}) });
            outcome = { response };
          } catch (error) {
            outcome = { error };
          }
          const response = outcome.response ?? outcome.error?.response;
          if (wentElsewhere(response)) throw redirectRefused(found.active);
          return { ...settled(response), result: outcome };
        },
      });
      if ('error' in outcome) throw outcome.error;
      return outcome.response;
    };
    return instance;
  };

  return {
    ...api,
    fetch: shieldFetch,
    angular,
    axios,
    /** Turns off what runs by itself (domGuard). Requests already sent are not touched. */
    stop() { for (const hook of hooks) hook.stop?.(); },
  };
}

// Plano 46 / W-B10 (#607): Context-aware sliding-window rate limiter & abuse guard (user / session / tenant / operation).
// Works behind corporate NAT/CGNAT where IP-only edge rate limits fail. Supports `observe` and `enforce` modes.
// Bounded: at most `maxKeys` live keys (a new key over the cap is would-block and never stored), expired buckets are
// pruned automatically when the cap is reached, and the key is a SHA-256 of the four parts (no raw subject or session
// id in memory). In-process only: each process keeps its own window.

import { createHash } from 'node:crypto';

export const CONTEXT_RATE_LIMITER_MAX_KEYS = 100_000;

/**
 * Creates an in-memory sliding-window context rate limiter keyed by `(tenant, subject, session, operation)`.
 * `mode`: `'observe'` (records wouldBlock=true without denying) or `'enforce'` (allowed=false on overflow).
 */
export function createContextRateLimiter({
  limit = 60,
  windowMs = 60_000,
  mode = 'observe',
  now = () => Date.now(),
  onViolation,
  maxKeys = CONTEXT_RATE_LIMITER_MAX_KEYS,
} = {}) {
  const cap = Math.max(1, Number(maxKeys) || CONTEXT_RATE_LIMITER_MAX_KEYS);
  const max = Math.max(1, Number(limit) || 60);
  const win = Math.max(1000, Number(windowMs) || 60_000);
  const effectiveMode = mode === 'enforce' ? 'enforce' : 'observe';
  const buckets = new Map();

  function keyOf(ctx = {}) {
    const part = v => (v == null || v === '' ? '-' : String(v).replace(/\|/g, '_'));
    return createHash('sha256')
      .update(`${part(ctx.tenant)}|${part(ctx.subject)}|${part(ctx.session)}|${part(ctx.operation)}`, 'utf8')
      .digest('hex');
  }

  function prune() {
    const cutoff = now() - win;
    for (const [k, hits] of buckets.entries()) {
      while (hits.length > 0 && hits[0] <= cutoff) hits.shift();
      if (hits.length === 0) buckets.delete(k);
    }
  }

  function report(result, ctx) {
    if (result.wouldBlock && typeof onViolation === 'function') {
      try { onViolation({ ...result, operation: ctx.operation ?? 'unknown' }); } catch { /* never throw */ }
    }
    return result;
  }

  return {
    check(ctx = {}) {
      const ts = now();
      const cutoff = ts - win;
      const key = keyOf(ctx);
      let hits = buckets.get(key);
      if (!hits) {
        if (buckets.size >= cap) prune();
        if (buckets.size >= cap) {
          return report({
            allowed: effectiveMode === 'observe',
            wouldBlock: true,
            mode: effectiveMode,
            count: 0,
            limit: max,
            retryAfterSeconds: Math.ceil(win / 1000),
          }, ctx);
        }
        hits = [];
        buckets.set(key, hits);
      }
      while (hits.length > 0 && hits[0] <= cutoff) hits.shift();

      const wouldExceed = hits.length >= max;
      if (!wouldExceed) hits.push(ts);

      const retryAfterMs = wouldExceed && hits.length > 0 ? Math.max(1, hits[0] + win - ts) : 0;
      const result = {
        allowed: effectiveMode === 'observe' ? true : !wouldExceed,
        wouldBlock: wouldExceed,
        mode: effectiveMode,
        count: hits.length,
        limit: max,
        retryAfterSeconds: Math.ceil(retryAfterMs / 1000),
      };

      return report(result, ctx);
    },

    prune,

    /** Live keys (tests). */
    get size() {
      return buckets.size;
    },

    /** True when a stored key contains `fragment` (tests: the keys are hashes). */
    holdsRawKey(fragment) {
      return [...buckets.keys()].some(k => k.includes(fragment));
    },
  };
}

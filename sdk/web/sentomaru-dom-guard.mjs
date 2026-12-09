/**
 * Plano 46 / W-B07 (#606): Opt-in LGPD-safe DOM guard against Magecart / client-side skimming.
 *
 * Privacy guarantee (LGPD): this module NEVER reads, stores, or transmits input values,
 * form field contents, cookies, or user PII. It inspects ONLY element tags and destination origins.
 *
 * W-188 Finding 13 fixes:
 *  - scanNode now inspects the whole inserted subtree (a nested <div><script src=evil> is no longer missed);
 *  - createDomGuard performs an initial scan of the existing DOM on start;
 *  - optional watchNetwork wraps fetch / XMLHttpRequest / sendBeacon to audit outbound ORIGINS only (never the body), restored on stop().
 */

// Elements that can load or post to another origin. Used both for subtree scanning and for the initial scan.
const GUARDED_SELECTOR = 'script,iframe,form,link';

function readAttr(node, name) {
  return typeof node.getAttribute === 'function' ? node.getAttribute(name) : node[name];
}

function extractOrigin(rawUrl, baseOrigin) {
  if (!rawUrl || typeof rawUrl !== 'string') return '';
  try {
    return new URL(rawUrl, baseOrigin || 'https://invalid.local').origin;
  } catch {
    return 'invalid-origin';
  }
}

function normalizeAllowedOrigins(origins, selfOrigin) {
  const allowed = new Set();
  if (selfOrigin) allowed.add(selfOrigin);
  for (const item of origins || []) {
    const origin = extractOrigin(item, selfOrigin);
    if (origin && origin !== 'invalid-origin') allowed.add(origin);
  }
  return allowed;
}

/**
 * Inspects a single DOM node (script, iframe, form, link) for unauthorized origins.
 * Pure helper usable both by MutationObserver in the browser and by Node unit tests. Reads only tag and destination, never values.
 */
export function inspectDomNode(node, { allowedOrigins, selfOrigin = '', allowInlineScripts = false } = {}) {
  if (!node || typeof node !== 'object') return null;
  const tag = String(node.tagName || '').toUpperCase();
  const allowed = allowedOrigins instanceof Set ? allowedOrigins : normalizeAllowedOrigins(allowedOrigins, selfOrigin);

  if (tag === 'SCRIPT') {
    const src = readAttr(node, 'src');
    if (src) {
      const origin = extractOrigin(src, selfOrigin);
      if (!allowed.has(origin)) {
        return { kind: 'unauthorized_script_origin', tag: 'SCRIPT', origin };
      }
      return null;
    }
    if (!allowInlineScripts) {
      return { kind: 'unauthorized_inline_script', tag: 'SCRIPT', origin: selfOrigin || 'inline' };
    }
    return null;
  }

  if (tag === 'IFRAME') {
    const src = readAttr(node, 'src');
    if (src) {
      const origin = extractOrigin(src, selfOrigin);
      if (!allowed.has(origin)) {
        return { kind: 'unauthorized_iframe_origin', tag: 'IFRAME', origin };
      }
    }
    return null;
  }

  if (tag === 'FORM') {
    const action = readAttr(node, 'action');
    if (action) {
      const origin = extractOrigin(action, selfOrigin);
      if (!allowed.has(origin)) {
        return { kind: 'unauthorized_form_action', tag: 'FORM', origin };
      }
    }
    return null;
  }

  if (tag === 'LINK') {
    const href = readAttr(node, 'href');
    if (href) {
      const origin = extractOrigin(href, selfOrigin);
      if (!allowed.has(origin)) {
        return { kind: 'unauthorized_link_origin', tag: 'LINK', origin };
      }
    }
    return null;
  }

  return null;
}

/**
 * Audits an outbound URL (e.g. fetch or sendBeacon) without reading any payload/body.
 */
export function inspectOutboundUrl(rawUrl, { allowedOrigins, selfOrigin = '' } = {}) {
  const allowed = allowedOrigins instanceof Set ? allowedOrigins : normalizeAllowedOrigins(allowedOrigins, selfOrigin);
  const origin = extractOrigin(rawUrl, selfOrigin);
  if (!origin || allowed.has(origin)) return null;
  return { kind: 'unauthorized_egress_origin', tag: 'NETWORK', origin };
}

// Reads the request URL out of the first argument of fetch / sendBeacon / XHR.open, tolerating a string, URL, or Request. Never touches the body.
function urlFromArg(arg) {
  if (typeof arg === 'string') return arg;
  if (arg && typeof arg === 'object') {
    if (typeof arg.href === 'string') return arg.href; // URL
    if (typeof arg.url === 'string') return arg.url;   // Request
  }
  return '';
}

/**
 * Starts an opt-in DOM guard using MutationObserver on the provided document/root.
 * Returns a controller with `{ violations, auditUrl, scanNode, stop }`.
 */
export function createDomGuard({
  root,
  allowedOrigins = [],
  selfOrigin = '',
  allowInlineScripts = false,
  onViolation,
  watchNetwork = false,
  networkTarget = globalThis,
  MutationObserverImpl = globalThis.MutationObserver,
} = {}) {
  const allowed = normalizeAllowedOrigins(allowedOrigins, selfOrigin);
  const seen = new Set();
  const violations = [];

  const emit = (violation) => {
    if (!violation) return;
    const key = `${violation.kind}|${violation.tag}|${violation.origin}`;
    if (seen.has(key)) return;
    seen.add(key);
    const event = { ...violation, observedAt: new Date().toISOString() };
    violations.push(event);
    if (typeof onViolation === 'function') {
      try {
        onViolation(event);
      } catch {
        // Guard callbacks must never break host page UX.
      }
    }
  };

  const inspectOne = (node) => emit(inspectDomNode(node, { allowedOrigins: allowed, selfOrigin, allowInlineScripts }));

  // Inspects the node AND its whole subtree: a nested <div><script src=evil></script></div> is caught, not only the inserted root (W-188 Finding 13).
  const scanNode = (node) => {
    if (!node || typeof node !== 'object') return;
    inspectOne(node);
    if (typeof node.querySelectorAll === 'function') {
      let matches = null;
      try { matches = node.querySelectorAll(GUARDED_SELECTOR); } catch { matches = null; }
      if (matches) for (const el of matches) inspectOne(el);
    }
  };

  const auditUrl = (rawUrl) => {
    const v = inspectOutboundUrl(rawUrl, { allowedOrigins: allowed, selfOrigin });
    emit(v);
    return v;
  };

  // Initial scan of the DOM already present when the guard starts (W-188 Finding 13): existing injected nodes are not missed.
  if (root && typeof root.querySelectorAll === 'function') scanNode(root);

  let observer = null;
  if (root && typeof MutationObserverImpl === 'function') {
    observer = new MutationObserverImpl((records) => {
      for (const rec of records || []) {
        if (rec.type === 'childList' && rec.addedNodes) {
          for (const added of rec.addedNodes) scanNode(added);
        } else if (rec.type === 'attributes' && rec.target) {
          scanNode(rec.target);
        }
      }
    });
    observer.observe(root, { childList: true, subtree: true, attributes: true, attributeFilter: ['src', 'action', 'href'] });
  }

  // Opt-in network watch: wrap fetch / XMLHttpRequest.open / sendBeacon to audit the destination ORIGIN only. The body is never read (LGPD). Restored on stop().
  const restores = [];
  if (watchNetwork && networkTarget) {
    if (typeof networkTarget.fetch === 'function') {
      const original = networkTarget.fetch;
      networkTarget.fetch = function (input, init) {
        try { auditUrl(urlFromArg(input)); } catch { /* audit never breaks the call */ }
        return original.apply(this, arguments);
      };
      restores.push(() => { networkTarget.fetch = original; });
    }
    const nav = networkTarget.navigator;
    if (nav && typeof nav.sendBeacon === 'function') {
      const original = nav.sendBeacon;
      nav.sendBeacon = function (url, data) {
        try { auditUrl(urlFromArg(url)); } catch { /* */ }
        return original.apply(this, arguments);
      };
      restores.push(() => { nav.sendBeacon = original; });
    }
    const xhrProto = typeof networkTarget.XMLHttpRequest === 'function' ? networkTarget.XMLHttpRequest.prototype : null;
    if (xhrProto && typeof xhrProto.open === 'function') {
      const original = xhrProto.open;
      xhrProto.open = function (method, url) {
        try { auditUrl(urlFromArg(url)); } catch { /* */ }
        return original.apply(this, arguments);
      };
      restores.push(() => { xhrProto.open = original; });
    }
  }

  return {
    violations,
    auditUrl,
    scanNode,
    stop() {
      if (observer && typeof observer.disconnect === 'function') observer.disconnect();
      for (const restore of restores) {
        try { restore(); } catch { /* */ }
      }
      restores.length = 0;
    },
  };
}

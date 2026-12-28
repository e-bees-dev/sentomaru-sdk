// w241, browser side of contracts/web/web-login-challenge-v1.md (kind "work"): finds n so that SHA-256("sentomaru-login-work-v1:" + id + ":" + n) starts with
// `bits` zero bits. It makes each attempt cost processing. It proves nothing about a person or an account.
//
// Why a SHA-256 here, in a package that otherwise uses only the platform's WebCrypto: `crypto.subtle.digest` is one asynchronous call per attempt, and WebKit
// answers about ten times fewer of them per second than Chromium. This one hashes PUBLIC data only (the challenge id and a counter). Never use it for a key,
// a password, a signature or a digest that is compared with a secret.

const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);
const H0 = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

const PREFIX = 'sentomaru-login-work-v1:';
const SLICE_MS = 8;
const WORKER_READY_MS = 2000;

function compress(state, w) {
  for (let i = 16; i < 64; i++) {
    const a = w[i - 15], b = w[i - 2];
    w[i] = w[i - 16] + w[i - 7]
      + ((a >>> 7 | a << 25) ^ (a >>> 18 | a << 14) ^ a >>> 3)
      + ((b >>> 17 | b << 15) ^ (b >>> 19 | b << 13) ^ b >>> 10);
  }
  let a = state[0], b = state[1], c = state[2], d = state[3], e = state[4], f = state[5], g = state[6], h = state[7];
  for (let i = 0; i < 64; i++) {
    const t = h + ((e >>> 6 | e << 26) ^ (e >>> 11 | e << 21) ^ (e >>> 25 | e << 7)) + (e & f ^ ~e & g) + K[i] + w[i] | 0;
    const u = ((a >>> 2 | a << 30) ^ (a >>> 13 | a << 19) ^ (a >>> 22 | a << 10)) + (a & b ^ a & c ^ b & c) | 0;
    h = g; g = f; f = e; e = d + t | 0; d = c; c = b; b = a; a = t + u | 0;
  }
  state[0] += a; state[1] += b; state[2] += c; state[3] += d; state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

/** `search(from, count)`: the first n of [from, from + count) that solves, or -1. The blocks that do not depend on n are hashed once. */
export function createWorkSearch(id, bits) {
  const prefix = new TextEncoder().encode(`${PREFIX}${id}:`);
  const words = new Uint32Array(64);
  const start = H0.slice();
  const fixed = prefix.length - prefix.length % 64;
  const load = (view, offset) => { for (let i = 0; i < 16; i++) words[i] = view.getUint32(offset + i * 4); };
  const prefixView = new DataView(prefix.buffer, prefix.byteOffset);
  for (let offset = 0; offset < fixed; offset += 64) { load(prefixView, offset); compress(start, words); }

  const tail = new Uint8Array(128);
  const tailView = new DataView(tail.buffer);
  const rest = prefix.length - fixed;
  tail.set(prefix.subarray(fixed));
  const state = new Uint32Array(8);
  return (from, count) => {
    for (let n = from; n < from + count; n++) {
      const digits = String(n);
      let end = rest;
      for (let i = 0; i < digits.length; i++) tail[end++] = digits.charCodeAt(i);
      const size = end + 9 > 64 ? 128 : 64;
      tail[end] = 0x80;
      tail.fill(0, end + 1, size);
      tailView.setUint32(size - 4, (fixed + end) * 8);
      state.set(start);
      for (let offset = 0; offset < size; offset += 64) { load(tailView, offset); compress(state, words); }
      if (Math.clz32(state[0]) >= bits) return n;
    }
    return -1;
  };
}

/** How many attempts the contract allows before giving up. */
export const workLimit = bits => 2 ** (bits + 4);

const nextTask = () => new Promise(resolve => {
  const channel = new MessageChannel();
  channel.port1.onmessage = () => { channel.port1.close(); resolve(); };
  channel.port2.postMessage(0);
});

async function solveInSlices(id, bits, signal) {
  const search = createWorkSearch(id, bits);
  const limit = workLimit(bits);
  const step = 128;
  let n = 0;
  while (n < limit) {
    const until = performance.now() + SLICE_MS;
    do {
      const found = search(n, step);
      if (found >= 0) return String(found);
      n += step;
    } while (n < limit && performance.now() < until);
    await nextTask();
    if (signal?.aborted) return null;
  }
  return null;
}

// One policy for the page, whatever the number of shields: without 'allow-duplicates' the name `sentomaru` can be created only once.
const policies = new WeakMap();
function scriptAddress(factory, address) {
  if (!factory?.createPolicy) return address;
  let known = policies.get(factory);
  if (!known) {
    const allowed = new Set();
    known = { allowed, policy: factory.createPolicy('sentomaru', { createScriptURL: value => { if (!allowed.has(value)) throw new TypeError('unexpected script URL'); return value; } }) };
    policies.set(factory, known);
  }
  known.allowed.add(address);
  return known.policy.createScriptURL(address);
}

/** The worker script, only from the page's own origin. Under `require-trusted-types-for 'script'` the page must allow the policy name `sentomaru`. */
function openWorker(address, scope) {
  const url = new URL(address, scope.document?.baseURI ?? scope.location.href);
  if (url.origin !== scope.location.origin) throw new TypeError('the worker must be served by the page origin');
  const script = scriptAddress(scope.trustedTypes, url.href);
  return () => new scope.Worker(script, { type: 'module' });
}

function solveInWorker(create, id, bits, signal) {
  return new Promise((resolve, reject) => {
    const worker = create();
    const finish = (settle, value) => {
      clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
      worker.terminate();
      settle(value);
    };
    const onAbort = () => finish(resolve, null);
    const timer = setTimeout(() => finish(reject, new Error('worker did not start')), WORKER_READY_MS);
    worker.onerror = event => { event.preventDefault?.(); finish(reject, new Error('worker failed')); };
    worker.onmessage = ({ data }) => {
      if (data === 'ready') clearTimeout(timer);
      else finish(resolve, data >= 0 ? String(data) : null);
    };
    signal?.addEventListener('abort', onAbort);
    worker.postMessage({ id, bits });
  });
}

/**
 * A solver. Without `worker` it runs in slices of up to 8 ms on the page's thread, giving the thread back between them. With `worker` (the address of
 * `sentomaru-web-work-worker.mjs`, on the page's origin) it runs there, and falls back to the slices, calling `onWorkerUnavailable`, when the worker cannot
 * start. `solve({ id, bits, signal })` gives the number as text, or null when there is none within the limit or the signal was aborted.
 */
export function createWorkSolver({ worker, onWorkerUnavailable, scope = globalThis } = {}) {
  let create; // undefined: not tried yet; null: no worker
  return async function solve({ id, bits, signal }) {
    if (signal?.aborted) return null;
    if (worker && create !== null) {
      try {
        create ??= openWorker(worker, scope);
        return await solveInWorker(create, id, bits, signal);
      } catch {
        create = null;
        onWorkerUnavailable?.();
      }
    }
    return solveInSlices(id, bits, signal);
  };
}

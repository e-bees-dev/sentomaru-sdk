import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { generateSessionKey, normalizeBodyBytes, encodeFormData, signFormData, signUpload, signRequest, SentomaruSigningError, MAX_SIGNED_BODY_BYTES, fileManifest } from './sentomaru-web-signer.mjs';
import { createAngularInterceptor, createSentomaruFetch, createSentomaruUpload, isStepUpResponse, STEP_UP_ERROR_CODE, STEP_UP_KIND } from './sentomaru-web-adapters.mjs';
import { Observable, from, switchMap, of, collect } from './test-support/mini-rx.mjs';

// #621. Node's fetch/Request/Response/FormData are the WHATWG ones the browser has (undici): a FormData put in a Request is serialized there, as in the browser.
const subtle = globalThis.crypto.subtle;
const sha256b64 = async bytes => btoa(String.fromCharCode(...new Uint8Array(await subtle.digest('SHA-256', bytes))));
const unwrap = v => v.slice(v.indexOf('=') + 1);
const vectors = JSON.parse(readFileSync(new URL('../../contracts/web/web-sdk-adapter-vectors-v1.json', import.meta.url), 'utf8'));

/** The RFC 9421 base the server rebuilds, verified with the public key: the same check the server's WebRequestSignatureVerifier makes. */
async function verifiesOnTheWire(request, publicKey) {
  const url = new URL(request.url);
  const bytes = new Uint8Array(await request.clone().arrayBuffer());
  const digest = request.headers.get('content-digest');
  assert.equal(digest, `sha-256=:${await sha256b64(bytes)}:`, 'Content-Digest is the digest of the bytes sent');
  const base = [`"@method": ${request.method}`, `"@authority": ${url.host}`, `"@path": ${url.pathname}`, `"@query": ?${url.search.slice(1)}`,
    `"content-digest": ${digest}`, `"@signature-params": ${unwrap(request.headers.get('signature-input'))}`].join('\n');
  const raw = Uint8Array.from(atob(unwrap(request.headers.get('signature')).slice(1, -1)), c => c.charCodeAt(0));
  return subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, publicKey, raw, new TextEncoder().encode(base));
}

const material = keyPair => { let n = 0; return async () => ({ keyPair, keyId: 'k1', nonce: `n-${++n}`, created: 1_800_000_000 }); };

test('the low-level signer refuses FormData, anything over 32 KiB and unknown bodies with a typed error; URLSearchParams and Blob are their sent bytes', async () => {
  assert.equal(new TextDecoder().decode(await normalizeBodyBytes(new URLSearchParams({ a: '1 2', b: 'pix' }))), 'a=1+2&b=pix');
  assert.equal(new TextDecoder().decode(await normalizeBodyBytes(new Blob(['hello-upload']))), 'hello-upload');
  const sent = new Uint8Array(await new Request('https://a.example.test/', { method: 'POST', body: new URLSearchParams({ a: '1 2', b: 'pix' }) }).arrayBuffer());
  assert.deepEqual(await normalizeBodyBytes(new URLSearchParams({ a: '1 2', b: 'pix' })), sent);
  const fd = new FormData();
  fd.append('a', '1');
  await assert.rejects(() => normalizeBodyBytes(fd), e => e instanceof SentomaruSigningError && e instanceof TypeError && e.code === 'unsignable-body');
  await assert.rejects(() => normalizeBodyBytes('x'.repeat(MAX_SIGNED_BODY_BYTES + 1)), e => e.code === 'body-too-large');
  await assert.rejects(() => normalizeBodyBytes(new Blob([new Uint8Array(MAX_SIGNED_BODY_BYTES + 1)])), e => e.code === 'body-too-large');
  await assert.rejects(() => normalizeBodyBytes(new ReadableStream()), e => e.code === 'unsignable-body');
  assert.equal((await normalizeBodyBytes('x'.repeat(MAX_SIGNED_BODY_BYTES))).length, MAX_SIGNED_BODY_BYTES);
});

test('fileManifest gives the SHA-256 of a large file for a signed manifest request', async () => {
  const file = new File([new Uint8Array(MAX_SIGNED_BODY_BYTES * 3).fill(7)], 'scan.pdf', { type: 'application/pdf' });
  const manifest = await fileManifest(file);
  assert.deepEqual({ ...manifest, sha256: undefined }, { name: 'scan.pdf', type: 'application/pdf', size: MAX_SIGNED_BODY_BYTES * 3, sha256: undefined });
  assert.equal(manifest.sha256, await sha256b64(await file.arrayBuffer()));
});

test('fetch: JSON, URLSearchParams, Blob, a built FormData and a Request with its own body are signed over the bytes on the wire', async () => {
  const keyPair = await generateSessionKey();
  const sent = [];
  const sFetch = createSentomaruFetch({ getProofMaterial: material(keyPair), fetchImpl: async r => { sent.push(r); return new Response('{}', { status: 200 }); }, baseOrigin: 'https://shop.example.test' });
  const fd = new FormData();
  fd.append('note', 'segundo envio');
  fd.append('doc', new Blob(['%PDF-1.7 tiny'], { type: 'application/pdf' }), 'contrato.pdf');
  await sFetch('/api/pay?x=1', { method: 'POST', body: JSON.stringify({ amount: 10 }), headers: { 'content-type': 'application/json' } });
  await sFetch('/api/form', { method: 'POST', body: new URLSearchParams({ a: '1', b: 'ç' }) });
  await sFetch('/api/blob', { method: 'PUT', body: new Blob(['raw bytes']) });
  await sFetch('/api/upload', { method: 'POST', body: fd });
  await sFetch(new Request('https://shop.example.test/api/req', { method: 'POST', body: 'from-the-request' }));
  assert.equal(sent.length, 5);
  for (const r of sent) assert.equal(await verifiesOnTheWire(r, keyPair.publicKey), true, r.url);
  assert.match(sent[3].headers.get('content-type'), /^multipart\/form-data; boundary=/);
  assert.equal(await sent[4].text(), 'from-the-request');
  assert.notEqual(sent[0].headers.get('signature-input'), sent[1].headers.get('signature-input'), 'one nonce per request');
});

test('fetch fails closed: no material, an oversized body or a signing error rejects and sends nothing; failClosed:false needs onUnsigned and records it', async () => {
  const keyPair = await generateSessionKey();
  let calls = 0;
  const fetchImpl = async () => { calls++; return new Response('{}'); };
  const closed = createSentomaruFetch({ getProofMaterial: async () => null, fetchImpl, baseOrigin: 'https://shop.example.test' });
  await assert.rejects(() => closed('/api/pay', { method: 'POST', body: '{}' }), e => e.code === 'no-proof-material');
  const big = createSentomaruFetch({ getProofMaterial: material(keyPair), fetchImpl, baseOrigin: 'https://shop.example.test' });
  await assert.rejects(() => big('/api/pay', { method: 'POST', body: 'x'.repeat(MAX_SIGNED_BODY_BYTES + 1) }), e => e.code === 'body-too-large');
  const broken = createSentomaruFetch({ getProofMaterial: async () => ({ keyPair, keyId: 'bad"id', nonce: 'n' }), fetchImpl, baseOrigin: 'https://shop.example.test' });
  await assert.rejects(() => broken('/api/pay', { method: 'POST', body: '{}' }), e => e instanceof SentomaruSigningError);
  assert.equal(calls, 0, 'nothing was sent');

  assert.throws(() => createSentomaruFetch({ getProofMaterial: async () => null, fetchImpl, failClosed: false }), TypeError);
  const recorded = [];
  const open = createSentomaruFetch({ getProofMaterial: async () => null, fetchImpl, failClosed: false, onUnsigned: (reason, info) => { recorded.push([reason, info.method]); }, baseOrigin: 'https://shop.example.test' });
  await open('/api/pay', { method: 'POST', body: '{}' });
  assert.deepEqual(recorded, [['no-proof-material', 'POST']]);
  assert.equal(calls, 1);

  const get = createSentomaruFetch({ getProofMaterial: async () => { throw new Error('must not be asked'); }, fetchImpl, baseOrigin: 'https://shop.example.test' });
  await get('/api/health');
  assert.equal(calls, 2, 'a GET is not a protected method and goes as is');
});

test('step-up is the structured answer of Sentomaru.AspNetCore (shared vector), and the retry signs again with a fresh nonce', async () => {
  const keyPair = await generateSessionKey();
  for (const c of vectors.stepUp) {
    const response = new Response(c.body, { status: c.status, headers: { 'content-type': c.contentType } });
    assert.equal(await isStepUpResponse(response), c.stepUp, c.name);
  }
  assert.equal(STEP_UP_ERROR_CODE, 'challenge-required');
  assert.equal(STEP_UP_KIND, 'step_up');

  const sent = [];
  const stepUpBody = vectors.stepUp.find(c => c.stepUp).body;
  const fetchImpl = async r => { sent.push(r); return sent.length === 1 ? new Response(stepUpBody, { status: 401, headers: { 'content-type': 'application/json; charset=utf-8' } }) : new Response('{"ok":true}'); };
  let stepUps = 0;
  const sFetch = createSentomaruFetch({ getProofMaterial: material(keyPair), fetchImpl, onStepUp: async () => { stepUps++; }, retryAfterStepUp: true, baseOrigin: 'https://shop.example.test' });
  const res = await sFetch('/api/pix', { method: 'POST', body: '{"amount":10}' });
  assert.equal(res.status, 200);
  assert.equal(stepUps, 1);
  assert.equal(sent.length, 2);
  for (const r of sent) assert.equal(await verifiesOnTheWire(r, keyPair.publicKey), true);
  assert.match(sent[1].headers.get('signature-input'), /nonce="n-2"/);

  const noRetry = [];
  const declined = createSentomaruFetch({ getProofMaterial: material(keyPair), fetchImpl: async r => { noRetry.push(r); return new Response(stepUpBody, { status: 401, headers: { 'content-type': 'application/json' } }); },
    onStepUp: () => false, retryAfterStepUp: true, baseOrigin: 'https://shop.example.test' });
  assert.equal((await declined('/api/pix', { method: 'POST', body: '{}' })).status, 401);
  assert.equal(noRetry.length, 1, 'onStepUp returning false stops the retry');
});

/** An Angular-shaped HttpRequest: immutable, clone({ setHeaders }), serializeBody() as HttpClient's. */
class NgRequest {
  constructor(method, url, body, headers = {}) { Object.assign(this, { method, url, urlWithParams: url, body, headers }); Object.freeze(this); }
  clone({ setHeaders, body } = {}) { return new NgRequest(this.method, this.url, body === undefined ? this.body : body, { ...this.headers, ...setHeaders }); }
  serializeBody() {
    const b = this.body;
    if (b === null || b === undefined) return null;
    if (typeof b === 'string' || b instanceof ArrayBuffer || b instanceof Blob || b instanceof FormData || b instanceof URLSearchParams) return b;
    return JSON.stringify(b);
  }
}

test('angular: the interceptor returns a lazy Observable, signs the serialized body, and the handler sees the signed request', async () => {
  const keyPair = await generateSessionKey();
  let asked = 0;
  const intercept = createAngularInterceptor({ rx: { from, switchMap }, getProofMaterial: async () => { asked++; return { keyPair, keyId: 'ng-1', nonce: `ng-${asked}`, created: 1_800_000_000 }; }, baseOrigin: 'https://portal.example.test' });
  const handled = [];
  const next = req => new Observable(o => { handled.push(req); o.next({ type: 4, status: 200, body: { ok: true } }); o.complete(); });

  const stream = intercept(new NgRequest('POST', '/api/documents/42/sign', { documentId: 'doc-42' }), next);
  assert.equal(typeof stream.subscribe, 'function');
  assert.equal(typeof stream.pipe, 'function');
  assert.equal(typeof stream.then, 'undefined', 'not a Promise');
  await new Promise(r => setTimeout(r, 10));
  assert.equal(asked, 0, 'lazy: nothing is signed before subscribe');

  const events = await collect(stream.pipe(switchMap(e => of({ ...e, seen: true }))));
  assert.deepEqual(events, [{ type: 4, status: 200, body: { ok: true }, seen: true }]);
  const signed = handled[0];
  const fetchShaped = new Request('https://portal.example.test/api/documents/42/sign', { method: 'POST', body: signed.serializeBody(), headers: signed.headers });
  assert.equal(await verifiesOnTheWire(fetchShaped, keyPair.publicKey), true);

  handled.length = 0;
  await collect(intercept(new NgRequest('GET', '/api/health', null), next));
  assert.equal(handled[0].headers.Signature, undefined, 'GET goes through unsigned');
});

test('angular fails closed in the stream: a body over 32 KiB or missing material is an Observable error and the handler is never called', async () => {
  const keyPair = await generateSessionKey();
  assert.throws(() => createAngularInterceptor({ getProofMaterial: async () => null }), /rx must be/);
  assert.throws(() => createAngularInterceptor({ rx: { from, switchMap }, getProofMaterial: async () => null, failClosed: false }), TypeError);
  let handled = 0;
  const next = req => new Observable(o => { handled++; o.next(req); o.complete(); });
  const intercept = createAngularInterceptor({ rx: { from, switchMap }, getProofMaterial: material(keyPair), baseOrigin: 'https://portal.example.test' });
  await assert.rejects(() => collect(intercept(new NgRequest('POST', '/api/upload', 'x'.repeat(MAX_SIGNED_BODY_BYTES + 1)), next)), e => e.code === 'body-too-large');
  const empty = createAngularInterceptor({ rx: { from, switchMap }, getProofMaterial: async () => null, baseOrigin: 'https://portal.example.test' });
  await assert.rejects(() => collect(empty(new NgRequest('POST', '/api/pay', { a: 1 }), next)), e => e.code === 'no-proof-material');
  assert.equal(handled, 0);

  const recorded = [];
  const open = createAngularInterceptor({ rx: { from, switchMap }, getProofMaterial: async () => null, failClosed: false, onUnsigned: r => { recorded.push(r); }, baseOrigin: 'https://portal.example.test' });
  const [forwarded] = await collect(open(new NgRequest('POST', '/api/pay', { a: 1 }), next));
  assert.equal(forwarded.headers.Signature, undefined);
  assert.deepEqual(recorded, ['no-proof-material']);
});

test('the adapter vectors were produced by this SDK: every signed request verifies and its digest is the one of its body', async () => {
  for (const v of vectors.signedRequests) {
    const key = await subtle.importKey('spki', Uint8Array.from(atob(v.publicKey), c => c.charCodeAt(0)), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    const body = Uint8Array.from(atob(v.bodyBase64), c => c.charCodeAt(0));
    const request = new Request(`https://${v.authority}${v.path}${v.query ? `?${v.query}` : ''}`, {
      method: v.method, body: body.length ? body : undefined, headers: { 'content-digest': v.contentDigest, 'signature-input': v.signatureInput, signature: v.signature },
    });
    assert.equal(await verifiesOnTheWire(request, key), true, v.name);
  }
  for (const name of ['formdata-built-request', 'formdata-signer', 'formdata-angular', 'upload-file']) assert.ok(vectors.signedRequests.some(v => v.name === name), name);
});

test('1.1.0 signFormData and signUpload sign the bytes already built', async () => {
  const keyPair = await generateSessionKey();
  const fd = new FormData();
  fd.append('note', 'upload assinado');
  fd.append('doc', new Blob(['%PDF-1.7 tiny'], { type: 'application/pdf' }), 'contrato.pdf');
  const out = await signFormData({ formData: fd, keyPair, keyId: 'k1', nonce: 'n-form', url: 'https://shop.example.test/api/upload?x=1', created: 1_800_000_000 });
  assert.match(out.contentType, /^multipart\/form-data; boundary=/);
  assert.equal(out.headers['Content-Type'], out.contentType);
  const boundary = out.contentType.split('boundary=')[1];
  assert.ok(new TextDecoder().decode(out.body).includes(boundary), 'the bytes carry the boundary of the Content-Type sent');
  const wire = new Request('https://shop.example.test/api/upload?x=1', { method: 'POST', body: out.body, headers: out.headers });
  assert.equal(await verifiesOnTheWire(wire, keyPair.publicKey), true);
  await assert.rejects(() => encodeFormData({}), TypeError);
  const big = new FormData();
  big.append('f', new Blob([new Uint8Array(MAX_SIGNED_BODY_BYTES)]), 'big.bin');
  await assert.rejects(() => encodeFormData(big), e => e.code === 'body-too-large');

  const up = await signUpload({ file: new File(['hello-upload'], 'a.txt', { type: 'text/plain' }), keyPair, keyId: 'k1', nonce: 'n-up', url: 'https://shop.example.test/api/up', created: 1_800_000_000 });
  assert.equal(up.headers['Content-Type'], 'text/plain');
  assert.equal(await verifiesOnTheWire(new Request('https://shop.example.test/api/up', { method: 'PUT', body: up.body, headers: up.headers }), keyPair.publicKey), true);
  await assert.rejects(() => signUpload({ file: 'x', keyPair, keyId: 'k1', nonce: 'n', url: 'https://a.example.test/' }), TypeError);
});

test('1.1.0 angular signs a FormData: the handler gets the ArrayBuffer that was signed and its Content-Type', async () => {
  const keyPair = await generateSessionKey();
  const intercept = createAngularInterceptor({ rx: { from, switchMap }, getProofMaterial: material(keyPair), baseOrigin: 'https://portal.example.test' });
  const fd = new FormData();
  fd.append('f', 'v');
  fd.append('doc', new Blob(['bytes'], { type: 'application/pdf' }), 'a.pdf');
  const handled = [];
  const [event] = await collect(intercept(new NgRequest('POST', '/api/upload', fd), req => new Observable(o => { handled.push(req); o.next(req); o.complete(); })));
  assert.ok(event.body instanceof ArrayBuffer);
  assert.match(event.headers['Content-Type'], /^multipart\/form-data; boundary=/);
  assert.ok(new TextDecoder().decode(event.body).includes(event.headers['Content-Type'].split('boundary=')[1]));
  const wire = new Request('https://portal.example.test/api/upload', { method: 'POST', body: event.serializeBody(), headers: event.headers });
  assert.equal(await verifiesOnTheWire(wire, keyPair.publicKey), true);
  assert.equal(handled.length, 1);
});

test('1.1.0 createSentomaruUpload: FormData and File go through the signed fetch', async () => {
  const keyPair = await generateSessionKey();
  const sent = [];
  const upload = createSentomaruUpload({ getProofMaterial: material(keyPair), fetchImpl: async r => { sent.push(r); return new Response('{}'); }, baseOrigin: 'https://shop.example.test' });
  const fd = new FormData();
  fd.append('f', 'v');
  await upload('/api/upload', fd);
  await upload('/api/file', new File(['abc'], 'a.txt', { type: 'text/plain' }));
  assert.deepEqual(sent.map(r => r.method), ['POST', 'PUT']);
  assert.match(sent[0].headers.get('content-type'), /^multipart\/form-data; boundary=/);
  for (const r of sent) assert.equal(await verifiesOnTheWire(r, keyPair.publicKey), true);
  assert.throws(() => upload('/api/x', 'text'), TypeError);
});

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { bodyForSigning, createRequestSigner, forgetSessionKey, indexedDbKeyStore, isNonExtractableP256, keyIdFor, loadOrCreateSessionKey, matchSignedRoute } from './sentomaru-web-session.mjs';

// Node has WebCrypto but no IndexedDB: the store here is a Map with the same three calls. The IndexedDB store itself runs in a real browser
// (verification/web_signer_browser, Playwright), where a stored pair is read back after a reload.
const subtle = globalThis.crypto.subtle;
const memoryStore = () => { const map = new Map(); return { map, get: async k => map.get(k), put: async (k, v) => { map.set(k, v); }, delete: async k => { map.delete(k); } }; };
const unsigned = value => value.slice(value.indexOf('=') + 1);

test('a key is created once, stored, and the same pair and key id come back on the next load', async () => {
  const store = memoryStore();
  const first = await loadOrCreateSessionKey({ store });
  assert.equal(first.created, true);
  assert.equal(first.keyPair.privateKey.extractable, false);
  await assert.rejects(() => subtle.exportKey('pkcs8', first.keyPair.privateKey));
  const second = await loadOrCreateSessionKey({ store });
  assert.equal(second.created, false);
  assert.equal(second.keyPair, first.keyPair);
  assert.equal(second.keyId, first.keyId);
  assert.match(first.keyId, /^wk-[A-Za-z0-9_-]{22}$/);
});

test('a stored value that is not a non-extractable P-256 pair is replaced, never used', async () => {
  const store = memoryStore();
  const extractable = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const p384 = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, false, ['sign', 'verify']);
  for (const bad of [extractable, p384, { privateKey: {}, publicKey: {} }, 'text']) {
    store.map.set('session', bad);
    const got = await loadOrCreateSessionKey({ store });
    assert.equal(got.created, true);
    assert.notEqual(got.keyPair, bad);
    assert.ok(isNonExtractableP256(store.map.get('session')));
  }
  await assert.rejects(() => loadOrCreateSessionKey({ store, name: 'x', generate: async () => extractable }), TypeError);
});

test('forget removes the stored pair', async () => {
  const store = memoryStore();
  await loadOrCreateSessionKey({ store });
  await forgetSessionKey({ store });
  assert.equal(store.map.size, 0);
});

test('the key id is the documented derivation of the public key', async () => {
  // SHA-256 of the empty input is 47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU= ; base64url, first 22 characters.
  assert.equal(await keyIdFor(''), 'wk-47DEQpj8HBSa-_TImW-5JC');
});

test('only same-origin requests on a listed method and path are signed', () => {
  const rules = [{ method: 'POST', path: '/api/documents/*' }, { method: 'post', path: '/api/login' }, { method: '*', path: /^\/api\/x\/\d+$/ }];
  const origin = 'https://lab.example.test';
  const m = (method, url) => matchSignedRoute(rules, { method, url, origin });
  assert.equal(m('POST', '/api/documents/d1/sign'), true);
  assert.equal(m('post', 'https://lab.example.test/api/login'), true);
  assert.equal(m('GET', '/api/documents/d1'), false);
  assert.equal(m('POST', '/api/login/extra'), false);
  assert.equal(m('DELETE', '/api/x/12'), true);
  assert.equal(m('POST', 'https://other.example.test/api/login'), false, 'another origin is never signed');
  assert.equal(m('POST', 'http://lab.example.test/api/login'), false, 'another scheme is another origin');
  assert.equal(matchSignedRoute(undefined, { method: 'POST', url: '/api/login', origin }), false);
  assert.equal(matchSignedRoute(rules, { method: 'POST', url: '/api/login', origin: undefined }), false);
});

test('the bytes signed are the bytes sent', () => {
  assert.deepEqual(bodyForSigning(undefined), { bytes: new Uint8Array(0), send: null, contentType: null });
  const object = bodyForSigning({ documentId: 'd1', n: 1 });
  assert.equal(object.send, '{"documentId":"d1","n":1}');
  assert.equal(new TextDecoder().decode(object.bytes), object.send);
  assert.equal(object.contentType, 'application/json');
  assert.equal(bodyForSigning('raw').send, 'raw');
  const bytes = new Uint8Array([1, 2, 3]);
  assert.equal(bodyForSigning(bytes).bytes, bytes);
  assert.throws(() => bodyForSigning(new Blob(['a'])), e => e instanceof TypeError && e.code === 'unsignable-body');
  const form = new FormData();
  form.append('a', '1');
  assert.throws(() => bodyForSigning(form), e => e.code === 'unsignable-body');
  assert.throws(() => bodyForSigning('x'.repeat(32_769)), e => e.code === 'body-too-large');
  // #621: URLSearchParams is signed as the urlencoded text fetch sends, and sent as that same text with that content type.
  const params = bodyForSigning(new URLSearchParams({ a: '1 2', b: 'ç' }));
  assert.deepEqual([params.send, params.contentType], ['a=1+2&b=%C3%A7', 'application/x-www-form-urlencoded;charset=UTF-8']);
  assert.deepEqual(params.bytes, new TextEncoder().encode(params.send));
  const view = new Uint16Array([1, 2]);
  assert.deepEqual([...bodyForSigning(view).bytes], [1, 0, 2, 0]);
});

test('the signer fetches one nonce per request and its headers verify over the RFC 9421 base', async () => {
  const { keyPair, keyId } = await loadOrCreateSessionKey({ store: memoryStore() });
  let calls = 0;
  const signer = createRequestSigner({ keyPair, keyId, fetchNonce: async () => `n-${++calls}`, now: () => 1_800_000_000 });
  const { headers, send } = await signer.sign({ method: 'POST', url: 'https://lab.example.test/api/documents/d1/sign', body: { documentId: 'd1' } });
  await signer.sign({ method: 'POST', url: 'https://lab.example.test/api/documents/d1/sign', body: 'x' });
  assert.equal(calls, 2);
  assert.match(headers['Signature-Input'], /nonce="n-1"/);
  const base = `"@method": POST\n"@authority": lab.example.test\n"@path": /api/documents/d1/sign\n"@query": ?\n"content-digest": ${headers['Content-Digest']}\n"@signature-params": ${unsigned(headers['Signature-Input'])}`;
  const raw = Uint8Array.from(atob(unsigned(headers.Signature).slice(1, -1)), c => c.charCodeAt(0));
  assert.equal(await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, keyPair.publicKey, raw, new TextEncoder().encode(base)), true);
  const digest = new Uint8Array(await subtle.digest('SHA-256', new TextEncoder().encode(send)));
  assert.equal(headers['Content-Digest'], `sha-256=:${btoa(String.fromCharCode(...digest))}:`);
});

test('a bad nonce, key or key id is refused before signing', async () => {
  const { keyPair, keyId } = await loadOrCreateSessionKey({ store: memoryStore() });
  await assert.rejects(() => createRequestSigner({ keyPair, keyId, fetchNonce: async () => 'a"b' }).sign({ method: 'GET', url: 'https://a.test/' }), TypeError);
  await assert.rejects(() => createRequestSigner({ keyPair, keyId, fetchNonce: async () => null }).sign({ method: 'GET', url: 'https://a.test/' }), TypeError);
  assert.throws(() => createRequestSigner({ keyPair, keyId: 'a b', fetchNonce: async () => 'n' }), TypeError);
  assert.throws(() => createRequestSigner({ keyPair: {}, keyId, fetchNonce: async () => 'n' }), TypeError);
  assert.throws(() => createRequestSigner({ keyPair, keyId }), TypeError);
});

test('without IndexedDB the store says so instead of failing later', () => {
  assert.throws(() => indexedDbKeyStore({ indexedDB: undefined }), TypeError);
});

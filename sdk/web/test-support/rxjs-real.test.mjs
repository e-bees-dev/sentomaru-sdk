// #637: the Angular interceptor against the real RxJS (root devDependency, pinned in the root package-lock.json), not the minimal Observable of mini-rx.mjs.
// Not part of `npm test` of the package (which needs no install): the CI job `web-sdk-tests` runs it after `npm ci`. HttpRequest is still Angular-shaped
// (no @angular/common/http here).
import test from 'node:test';
import assert from 'node:assert/strict';
import { Observable, from, of, switchMap, firstValueFrom, toArray, lastValueFrom } from 'rxjs';
import { createAngularInterceptor } from '../sentomaru-web-adapters.mjs';
import { generateSessionKey } from '../sentomaru-web-signer.mjs';

const ORIGIN = 'https://portal.example.test';
const request = (method, url, body, headers = {}) => ({
  method, url, urlWithParams: url, body, headers,
  serializeBody: () => (body === null || typeof body === 'string' ? body : JSON.stringify(body)),
  clone: ({ setHeaders } = {}) => request(method, url, body, { ...headers, ...setHeaders }),
});
const interceptor = options => createAngularInterceptor({ rx: { from, switchMap }, baseOrigin: ORIGIN, ...options });

test('real rxjs: lazy until subscribe, signs, and composes with rxjs operators', async () => {
  const keyPair = await generateSessionKey();
  let asked = 0;
  const intercept = interceptor({ getProofMaterial: async () => ({ keyPair, keyId: 'ng-1', nonce: `ng-${++asked}` }) });
  const handled = [];
  const stream = intercept(request('POST', '/api/sign', { documentId: 'doc-42' }), req => { handled.push(req); return of({ status: 100 }, { status: 200 }); });
  assert.ok(stream instanceof Observable);
  await new Promise(r => setTimeout(r, 20));
  assert.equal(asked, 0);
  assert.deepEqual(await lastValueFrom(stream.pipe(toArray())), [{ status: 100 }, { status: 200 }]);
  assert.match(handled[0].headers['Signature-Input'], /nonce="ng-1"/);
  assert.ok(handled[0].headers.Signature);
  // A second subscription (HttpClient retry) signs again with fresh material.
  await firstValueFrom(stream);
  assert.match(handled[1].headers['Signature-Input'], /nonce="ng-2"/);
});

test('real rxjs: unsubscribe before the signature is ready never reaches the next handler', async () => {
  const keyPair = await generateSessionKey();
  let release;
  const gate = new Promise(r => { release = r; });
  const intercept = interceptor({ getProofMaterial: async () => { await gate; return { keyPair, keyId: 'ng-1', nonce: 'n' }; } });
  let handled = 0;
  const subscription = intercept(request('POST', '/api/pay', '{}'), () => { handled++; return of(1); }).subscribe();
  await new Promise(r => setTimeout(r, 5));
  subscription.unsubscribe();
  release();
  await new Promise(r => setTimeout(r, 50));
  assert.equal(handled, 0);
});

test('real rxjs: fail closed is an Observable error and nothing is sent', async () => {
  const intercept = interceptor({ getProofMaterial: async () => null });
  let handled = 0;
  await assert.rejects(firstValueFrom(intercept(request('POST', '/api/pay', '{}'), () => { handled++; return of(1); })), e => e.code === 'no-proof-material');
  assert.equal(handled, 0);
});

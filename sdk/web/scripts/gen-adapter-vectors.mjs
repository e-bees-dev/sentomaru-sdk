// #621: writes contracts/web/web-sdk-adapter-vectors-v1.json with requests SIGNED BY THIS SDK (createSentomaruFetch over Node's WHATWG Request, the same
// serialization the browser uses), so the .NET side checks them through SentomaruWebSession.ProofFrom and the server's WebRequestSignatureVerifier
// (WebSdkAdapterParityTests). The keys are generated here and discarded; nothing secret is written. Run from sdk/web: node scripts/gen-adapter-vectors.mjs
import { writeFileSync } from 'node:fs';
import { generateSessionKey, exportPublicKey, signFormData, signUpload } from '../sentomaru-web-signer.mjs';
import { from, switchMap, of, collect } from '../test-support/mini-rx.mjs';
import { createSentomaruFetch, createAngularInterceptor } from '../sentomaru-web-adapters.mjs';

const toB64 = bytes => Buffer.from(bytes).toString('base64');
const keyPair = await generateSessionKey();
const publicKey = await exportPublicKey(keyPair);
let n = 0;
let captured;
const sFetch = createSentomaruFetch({
  getProofMaterial: async () => ({ keyPair, keyId: 'k-sdk', nonce: `sdk-nonce-${++n}`, created: 1_800_000_000 }),
  fetchImpl: async request => { captured = request; return new Response('{}'); },
  baseOrigin: 'https://shop.example.test',
});

const fd = new FormData();
fd.append('note', 'segundo envio');
fd.append('doc', new Blob(['%PDF-1.7 tiny'], { type: 'application/pdf' }), 'contrato.pdf');
const cases = [
  ['json', '/api/pay?x=1', { method: 'POST', body: JSON.stringify({ amount: 10, currency: 'BRL' }), headers: { 'content-type': 'application/json' } }],
  ['urlencoded', '/api/form', { method: 'POST', body: new URLSearchParams({ a: '1 2', b: 'ç' }) }],
  ['blob', '/api/blob', { method: 'PUT', body: new Blob([new Uint8Array([0, 1, 2, 250, 255])]) }],
  ['formdata-built-request', '/api/upload', { method: 'POST', body: fd }],
  ['request-object', new Request('https://shop.example.test/api/req?b=2&a=1', { method: 'POST', body: 'from-the-request' }), undefined],
  ['empty-delete', '/api/items/9', { method: 'DELETE' }],
];

const signedRequests = [];
for (const [name, input, init] of cases) {
  await sFetch(input, init);
  const url = new URL(captured.url);
  signedRequests.push({
    name, publicKey, keyId: 'k-sdk', nonce: captured.headers.get('signature-input').match(/nonce="([^"]+)"/)[1], now: 1_800_000_000,
    method: captured.method, authority: url.host, path: url.pathname, query: url.search ? url.search.slice(1) : null,
    contentType: captured.headers.get('content-type'), bodyBase64: toB64(new Uint8Array(await captured.arrayBuffer())),
    contentDigest: captured.headers.get('content-digest'), signatureInput: captured.headers.get('signature-input'), signature: captured.headers.get('signature'),
  });
}

// 1.1.0 (#631): the signer's own FormData and upload, and the Angular interceptor over a FormData. Bytes are built once and signed; the vector stores those bytes.
const wireOf = (name, method, urlText, out, nonce) => {
  const url = new URL(urlText);
  return {
    name, publicKey, keyId: 'k-sdk', nonce, now: 1_800_000_000, method, authority: url.host, path: url.pathname, query: url.search ? url.search.slice(1) : null,
    contentType: out.headers['Content-Type'], bodyBase64: toB64(out.body), contentDigest: out.headers['Content-Digest'], signatureInput: out.headers['Signature-Input'], signature: out.headers.Signature,
  };
};
const base = { keyPair, keyId: 'k-sdk', created: 1_800_000_000 };
const signerForm = new FormData();
signerForm.append('note', 'terceiro envio');
signerForm.append('doc', new Blob(['%PDF-1.7 tiny'], { type: 'application/pdf' }), 'contrato.pdf');
signedRequests.push(wireOf('formdata-signer', 'POST', 'https://shop.example.test/api/upload?via=signer',
  await signFormData({ ...base, formData: signerForm, nonce: 'sdk-nonce-signer', url: 'https://shop.example.test/api/upload?via=signer' }), 'sdk-nonce-signer'));
signedRequests.push(wireOf('upload-file', 'PUT', 'https://shop.example.test/api/file',
  await signUpload({ ...base, file: new File(['conteudo do arquivo'], 'a.txt', { type: 'text/plain' }), nonce: 'sdk-nonce-file', url: 'https://shop.example.test/api/file' }), 'sdk-nonce-file'));
{
  const ngForm = new FormData();
  ngForm.append('note', 'angular');
  ngForm.append('doc', new Blob(['ng bytes'], { type: 'application/octet-stream' }), 'ng.bin');
  const make = (body, headers = {}) => ({ method: 'POST', url: '/api/ng-upload', urlWithParams: '/api/ng-upload', body, headers, serializeBody: () => body, clone: u => make(u.body ?? body, { ...headers, ...u.setHeaders }) });
  const intercept = createAngularInterceptor({ rx: { from, switchMap }, getProofMaterial: async () => ({ ...base, nonce: 'sdk-nonce-ng' }), baseOrigin: 'https://shop.example.test' });
  const [handled] = await collect(intercept(make(ngForm), r => of(r)));
  signedRequests.push(wireOf('formdata-angular', 'POST', 'https://shop.example.test/api/ng-upload',
    { body: new Uint8Array(handled.body), headers: handled.headers }, 'sdk-nonce-ng'));
}

const stepUp = [
  { name: 'aspnetcore-step-up', status: 401, contentType: 'application/json; charset=utf-8', body: '{"code":"challenge-required","attestationReason":null,"challengeKind":"step_up"}', stepUp: true },
  { name: 'challenge-fresh-signals', status: 401, contentType: 'application/json; charset=utf-8', body: '{"code":"challenge-required","attestationReason":null,"challengeKind":"fresh_signals"}', stepUp: false },
  { name: 'challenge-without-kind', status: 401, contentType: 'application/json; charset=utf-8', body: '{"code":"challenge-required"}', stepUp: false },
  { name: 'other-401', status: 401, contentType: 'application/json', body: '{"code":"unauthorized","challengeKind":"step_up"}', stepUp: false },
  { name: 'text-mentioning-step-up', status: 401, contentType: 'text/plain', body: 'step_up STEP_UP_REQUIRED challenge-required', stepUp: false },
  { name: 'forbidden-with-step-up-body', status: 403, contentType: 'application/json', body: '{"code":"challenge-required","challengeKind":"step_up"}', stepUp: false },
];

const document = {
  version: 'web-sdk-adapter-vectors-v1',
  note: 'Synthetic, issue #621. signedRequests were produced by @ebees/sentomaru-web createSentomaruFetch (sdk/web/scripts/gen-adapter-vectors.mjs) over Node\'s WHATWG Request; the private key was discarded. stepUp lists the answers the SDK reads as step-up: only the body Sentomaru.AspNetCore writes for a step_up challenge.',
  maxSignedBodyBytes: 32768,
  signedRequests,
  stepUp,
};
writeFileSync(new URL('../../../contracts/web/web-sdk-adapter-vectors-v1.json', import.meta.url), `${JSON.stringify(document, null, 2)}\n`);
console.log(`wrote ${signedRequests.length} signed requests and ${stepUp.length} step-up cases`);

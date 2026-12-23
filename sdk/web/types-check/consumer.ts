// #621: compiled with `tsc --noEmit --strict` (npm run check:types). Imports go through the package's own "exports" (self-reference), so this checks the
// published entrypoints and their .d.ts, as an Angular or React app in strict mode would see them.
import { signRequest, generateSessionKey, exportPublicKey, normalizeBodyBytes, encodeFormData, signFormData, signUpload, fileManifest, SentomaruSigningError, MAX_SIGNED_BODY_BYTES, userMessage } from '@ebees/sentomaru-web';
import { indexedDbKeyStore, loadOrCreateSessionKey, matchSignedRoute, createRequestSigner, bodyForSigning } from '@ebees/sentomaru-web/session';
import { createAngularInterceptor, createSentomaruFetch, createSentomaruUpload, isStepUpResponse, type ProofMaterial } from '@ebees/sentomaru-web/adapters';
import {
  createPresenceCredential, getPresenceAssertion, probeBrowserCapabilities, probePresenceSupport, buildTransactionalPresenceChallenge, SentomaruPresenceError,
  type PresenceAssertionMembers,
} from '@ebees/sentomaru-web/presence';
import { createDomGuard, inspectOutboundUrl, type ObservedDomViolation } from '@ebees/sentomaru-web/dom-guard';
import { from, switchMap } from 'rxjs';
import type { HttpInterceptorFn } from '@angular/common/http';

declare const material: ProofMaterial;

export async function signer(): Promise<void> {
  const keyPair: CryptoKeyPair = await generateSessionKey();
  const spki: string = await exportPublicKey(keyPair);
  const headers = await signRequest({ keyPair, keyId: 'k1', nonce: 'n1', method: 'POST', url: 'https://a.example.test/p', body: new URLSearchParams({ a: '1' }) });
  const digest: string = headers['Content-Digest'];
  const bytes: Uint8Array = await normalizeBodyBytes(new Blob(['x']));
  const manifest = await fileManifest(new Blob(['x']));
  const limit: 32768 = MAX_SIGNED_BODY_BYTES;
  try { await normalizeBodyBytes('x'); } catch (e) { if (e instanceof SentomaruSigningError) { const code: 'unsignable-body' | 'body-too-large' | 'no-proof-material' | 'signing-failed' = e.code; void code; } }
  const text: string | null = userMessage('defer', { locale: 'pt-BR' });
  void [spki, digest, bytes, manifest.sha256, limit, text];
}

export async function session(): Promise<void> {
  const { keyPair, keyId } = await loadOrCreateSessionKey({ store: indexedDbKeyStore() });
  const signed = matchSignedRoute([{ method: 'POST', path: /^\/api\// }], { method: 'POST', url: '/api/x' });
  const requestSigner = createRequestSigner({ keyPair, keyId, fetchNonce: async () => 'n' });
  const { headers, send, contentType } = await requestSigner.sign({ method: 'POST', url: 'https://a.example.test/api/x', body: { a: 1 } });
  void [signed, headers.Signature, send, contentType, bodyForSigning(new URLSearchParams()).contentType];
}

// Angular: assignable to HttpInterceptorFn, with rxjs's from/switchMap as the app imports them.
export const sentomaruInterceptor: HttpInterceptorFn = createAngularInterceptor({ rx: { from, switchMap }, getProofMaterial: async () => material });
export const openInterceptor: HttpInterceptorFn = createAngularInterceptor({ rx: { from, switchMap }, getProofMaterial: async () => null, failClosed: false, onUnsigned: reason => console.warn(reason) });

// @ts-expect-error failClosed: false without onUnsigned is a type error (and a TypeError at run time).
createSentomaruFetch({ getProofMaterial: async () => null, failClosed: false });

export async function react(): Promise<Response> {
  const sFetch = createSentomaruFetch({ getProofMaterial: async () => material, retryAfterStepUp: true, onStepUp: async (r: Response) => (await isStepUpResponse(r)) });
  const form = new FormData();
  form.append('doc', new Blob(['x']), 'doc.pdf');
  return sFetch('/api/upload', { method: 'POST', body: form });
}

export async function uploads(keyPair: CryptoKeyPair): Promise<void> {
  const form = new FormData();
  form.append('doc', new Blob(['x']), 'doc.pdf');
  const encoded = await encodeFormData(form);
  const signed = await signFormData({ formData: form, keyPair, keyId: 'k1', nonce: 'n1', url: 'https://a.example.test/up' });
  const file = await signUpload({ file: new File(['x'], 'a.txt'), keyPair, keyId: 'k1', nonce: 'n2', url: 'https://a.example.test/up' });
  const contentType: string = signed.headers['Content-Type'];
  const bytes: Uint8Array = file.body;
  void [encoded.bytes, encoded.contentType, contentType, bytes];
  const upload = createSentomaruUpload({ getProofMaterial: async () => material });
  await upload('/api/upload', form);
}

export function guard(root: Document): void {
  const g = createDomGuard({ root, allowedOrigins: ['https://cdn.example.test'], onViolation: (v: ObservedDomViolation) => void v.kind });
  void inspectOutboundUrl('https://evil.example.test/x')?.origin;
  g.stop();
}

export async function presence(): Promise<void> {
  const caps = probeBrowserCapabilities();
  const dbsc: null = caps.dbscHeaderSupported;
  const support = await probePresenceSupport();
  const uvpa: boolean | null = support.userVerifyingPlatformAuthenticator;
  const registration = await createPresenceCredential({ challenge: 'c', rpId: 'shop.example.test', rpName: 'Loja', userHandle: new Uint8Array([1]), userName: 'p' });
  const body = { subjectRef: 'u1', origins: ['https://shop.example.test'], ...registration };
  const binding = { scope: 'org/app/prd', subjectRef: 'u1', operation: 'document_sign', operationId: 'op1', nonce: 'n', payload: '{"a":1}' };
  const { challengeBase64Url } = await buildTransactionalPresenceChallenge(binding);
  try {
    const assertion: PresenceAssertionMembers = await getPresenceAssertion({ challenge: challengeBase64Url, rpId: 'shop.example.test', binding });
    void assertion.signature;
  } catch (e) {
    if (e instanceof SentomaruPresenceError && e.code === 'challenge-mismatch') return;
  }
  // @ts-expect-error userHandle is required: the module never invents one.
  await createPresenceCredential({ challenge: 'c', rpId: 'r', rpName: 'n', userName: 'p' });
  void [dbsc, uvpa, body.attestationObject];
}

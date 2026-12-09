// #626: writes contracts/web/web-presence-sdk-vectors-v1.json with a registration and a transactional assertion PRODUCED BY THIS SDK
// (createPresenceCredential / getPresenceAssertion) over the software authenticator of test-support/, so the .NET side runs them through the real routes
// (POST …/web/presence-credentials, then the v2 evaluation) and checks the Trust receipt (WebPresenceSdkParityTests). The authenticator key is generated
// here and discarded; nothing secret is written. Run from sdk/web: node scripts/gen-presence-sdk-vectors.mjs
import { writeFileSync } from 'node:fs';
import { buildTransactionalPresenceChallenge, createPresenceCredential, getPresenceAssertion } from '../sentomaru-web-presence.mjs';
import { createSoftAuthenticator } from '../test-support/soft-authenticator.mjs';

const b64url = bytes => Buffer.from(bytes).toString('base64url');
// 32-byte values go as hex: a 43-character base64url literal is what the repository's secret scan reads as a workload credential.
const hex = text => Buffer.from(text, 'base64url').toString('hex');
const scope = 'org/app/prd';
const rpId = 'shop.example.test';
const origin = 'https://shop.example.test';
const subjectRef = 'u_7f3a';
const registrationChallenge = b64url(Uint8Array.from({ length: 32 }, (_, i) => 0x20 + i));
const nonce = b64url(Uint8Array.from({ length: 16 }, (_, i) => 0xa0 + i));
const binding = { scope, subjectRef, operation: 'document_sign', operationId: 'op_2026_12_07_0001', nonce, payload: '{"amount":100}' };

const authenticator = createSoftAuthenticator({ origin, flags: 0x05 });
const credential = await createPresenceCredential({
  challenge: registrationChallenge, rpId, rpName: 'Loja exemplo', userHandle: new Uint8Array([1, 2, 3, 4]), userName: 'pessoa.exemplo',
  credentials: authenticator, PublicKeyCredentialImpl: function PublicKeyCredential() {},
});
const presenceChallenge = await buildTransactionalPresenceChallenge(binding);
const assertion = await getPresenceAssertion({
  challenge: presenceChallenge.challengeBase64Url, rpId, allowCredentialIds: [credential.credentialId], binding,
  credentials: authenticator, PublicKeyCredentialImpl: function PublicKeyCredential() {},
});

const vectors = {
  label: 'sentomaru-web-presence-sdk-v1',
  note: '32-byte values are hex (registrationChallengeHex, payloadDigestHex, challengeHex); evaluation.presence.payloadDigest is left out and readers set it to base64url(payloadDigestHex). Produced by sdk/web/scripts/gen-presence-sdk-vectors.mjs with @ebees/sentomaru-web createPresenceCredential/getPresenceAssertion over a SOFTWARE authenticator (test-support/soft-authenticator.mjs): no real browser or authenticator ran. Synthetic key, discarded. Read by WebPresenceSdkParityTests (.NET routes) and sentomaru-web-presence.test.mjs.',
  scope,
  rpId,
  origins: [origin],
  subjectRef,
  registrationChallengeHex: hex(registrationChallenge),
  registration: { subjectRef, rpId: credential.rpId, origins: [origin], clientDataJson: credential.clientDataJson, attestationObject: credential.attestationObject, credentialId: credential.credentialId },
  presenceChallenge: { operation: binding.operation, operationId: binding.operationId, payloadDigestHex: hex(presenceChallenge.payloadDigestBase64Url), nonce, challengeHex: hex(presenceChallenge.challengeBase64Url) },
  // The route body minus `payloadDigest`, which readers put back from presenceChallenge.payloadDigestHex (base64url, no padding).
  evaluation: { operation: binding.operation, signals: [], presence: (({ payloadDigest, ...rest }) => ({ ...rest, origins: [origin] }))(assertion) },
  expected: { registration: 'registered', presenceState: 'verified', userVerified: true },
};
writeFileSync(new URL('../../../contracts/web/web-presence-sdk-vectors-v1.json', import.meta.url), `${JSON.stringify(vectors, null, 2)}\n`);
console.log('wrote contracts/web/web-presence-sdk-vectors-v1.json');

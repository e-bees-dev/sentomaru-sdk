// #626, TEST ONLY (not in the package `files`): a software stand-in for `navigator.credentials` that runs the WebAuthn ceremonies the way a browser and a
// platform authenticator do, with a WebCrypto P-256 key: clientDataJSON with type, challenge and origin; authenticatorData with the rpId hash, the flags and
// a counter; attestation "none" in CBOR; the assertion signature (DER) over authenticatorData || SHA-256(clientDataJSON). It is not a real authenticator
// (no user, no secure hardware, no attestation); it lets the SDK's calls be checked against the server's verifier.

const enc = new TextEncoder();
const b64url = bytes => Buffer.from(bytes).toString('base64url');

// ---- minimal CBOR writer (definite lengths, shortest arguments), enough for an attestation object with fmt "none" ----
function head(out, major, value) {
  const m = major << 5;
  if (value < 24) out.push(m | value);
  else if (value < 0x100) out.push(m | 24, value);
  else if (value < 0x10000) out.push(m | 25, value >> 8, value & 0xff);
  else throw new RangeError('CBOR value too large for this writer');
}
const int = (out, v) => (v >= 0 ? head(out, 0, v) : head(out, 1, -1 - v));
const bytes = (out, b) => { head(out, 2, b.length); out.push(...b); };
const text = (out, t) => { const b = enc.encode(t); head(out, 3, b.length); out.push(...b); };

/** P1363 (64 bytes) to DER SEQUENCE { INTEGER r, INTEGER s }, as authenticators return ES256 signatures. */
function p1363ToDer(sig) {
  const integer = half => {
    let i = 0;
    while (i < half.length - 1 && half[i] === 0) i++;
    let v = Array.from(half.slice(i));
    if (v[0] & 0x80) v = [0, ...v];
    return [0x02, v.length, ...v];
  };
  const body = [...integer(sig.slice(0, 32)), ...integer(sig.slice(32))];
  return new Uint8Array([0x30, body.length, ...body]);
}

const domError = name => Object.assign(new Error(name), { name });

/**
 * `origin` is the page origin the browser would write in clientDataJSON. Options: `flags` for the assertion (0x05 = UP+UV, 0x01 = UP only),
 * `registrationFlags` (0x45 = UP+UV+AT), `refuse` to throw that DOMException name from both ceremonies, `subtle`.
 */
export function createSoftAuthenticator({ origin, flags = 0x05, registrationFlags = 0x45, refuse, subtle = globalThis.crypto.subtle } = {}) {
  const credentials = new Map();
  const calls = [];

  const authData = async (rpId, flagByte, counter, attested) => {
    const rpHash = new Uint8Array(await subtle.digest('SHA-256', enc.encode(rpId)));
    return new Uint8Array([...rpHash, flagByte, (counter >>> 24) & 0xff, (counter >>> 16) & 0xff, (counter >>> 8) & 0xff, counter & 0xff, ...(attested ?? [])]);
  };
  const clientData = (type, challenge) => enc.encode(JSON.stringify({ type, challenge: b64url(challenge), origin, crossOrigin: false }));

  return {
    calls,
    async create({ publicKey }) {
      calls.push({ method: 'create', publicKey });
      if (refuse) throw domError(refuse);
      if (!publicKey.pubKeyCredParams.some(p => p.alg === -7)) throw domError('NotSupportedError');
      const keyPair = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
      const raw = new Uint8Array(await subtle.exportKey('raw', keyPair.publicKey));
      const id = crypto.getRandomValues(new Uint8Array(16));
      credentials.set(b64url(id), { keyPair, rpId: publicKey.rp.id, counter: 0 });
      const cose = [];
      head(cose, 5, 5); int(cose, 1); int(cose, 2); int(cose, 3); int(cose, -7); int(cose, -1); int(cose, 1);
      int(cose, -2); bytes(cose, raw.slice(1, 33)); int(cose, -3); bytes(cose, raw.slice(33, 65));
      const attested = [...new Uint8Array(16), 0, id.length, ...id, ...cose];
      const auth = await authData(publicKey.rp.id, registrationFlags, 0, attested);
      const att = [];
      head(att, 5, 3); text(att, 'fmt'); text(att, 'none'); text(att, 'attStmt'); head(att, 5, 0); text(att, 'authData'); bytes(att, auth);
      return {
        type: 'public-key', id: b64url(id), rawId: id.buffer,
        response: { clientDataJSON: clientData('webauthn.create', publicKey.challenge).buffer, attestationObject: new Uint8Array(att).buffer },
      };
    },
    async get({ publicKey }) {
      calls.push({ method: 'get', publicKey });
      if (refuse) throw domError(refuse);
      const allowed = publicKey.allowCredentials.map(c => b64url(c.id));
      const id = allowed.find(a => credentials.get(a)?.rpId === publicKey.rpId) ?? [...credentials.keys()].find(k => credentials.get(k).rpId === publicKey.rpId);
      if (!id) throw domError('NotAllowedError');
      const entry = credentials.get(id);
      entry.counter += 1;
      const auth = await authData(publicKey.rpId, flags, entry.counter);
      const client = clientData('webauthn.get', publicKey.challenge);
      const signed = new Uint8Array([...auth, ...new Uint8Array(await subtle.digest('SHA-256', client))]);
      const p1363 = new Uint8Array(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, entry.keyPair.privateKey, signed));
      return {
        type: 'public-key', id, rawId: Uint8Array.from(Buffer.from(id, 'base64url')).buffer,
        response: { clientDataJSON: client.buffer, authenticatorData: auth.buffer, signature: p1363ToDer(p1363).buffer, userHandle: new Uint8Array([9, 9]).buffer },
      };
    },
  };
}

// Plano 46 / W-B14 (#609): Fastly Compute@Edge connector for Sentomaru Shield Web.
// Strips every client-sent X-Sentomaru-Edge-* header (only those: the SDK's other X-Sentomaru-* headers pass untouched) and forwards
// edge metadata to the origin. The origin trusts it ONLY when
// x-sentomaru-edge-auth carries the shared secret (pass `edgeSecret` from a Fastly secret store, never from the request).

const JA4_FORMAT = /^[a-z0-9_]{1,64}$/;

export function sanitizeAndAttachSentomaruHeaders(request, { clientIp = '', asn = '', ja4 = '', botScore = null, edgeSecret = '' } = {}) {
  const headers = new Headers(request.headers);
  for (const key of Array.from(headers.keys())) {
    if (key.toLowerCase().startsWith('x-sentomaru-edge-')) {
      headers.delete(key);
    }
  }
  headers.set('x-sentomaru-edge-provider', 'fastly-compute');
  if (edgeSecret) headers.set('x-sentomaru-edge-auth', String(edgeSecret));
  if (clientIp) headers.set('x-sentomaru-edge-client-ip', String(clientIp));
  if (/^[0-9]{1,10}$/.test(String(asn))) headers.set('x-sentomaru-edge-asn', String(asn));
  const fp = String(ja4).toLowerCase();
  if (JA4_FORMAT.test(fp)) headers.set('x-sentomaru-edge-ja4', fp);
  if (Number.isInteger(botScore) && botScore >= 1 && botScore <= 99) headers.set('x-sentomaru-edge-bot-score', String(botScore));
  return headers;
}

/**
 * The Compute request handler: the client request with the stamped headers, sent to the origin backend. Everything platform-specific
 * comes in `deps` so the handler runs (and is tested) outside Fastly: `fetch`, the backend name, the secret and the ASN lookup.
 */
export async function handleSentomaruEdgeRequest(event, { fetch: send, backend = 'origin', edgeSecret = '', asnFor = () => '' } = {}) {
  const request = event.request;
  const clientIp = event.client?.address ?? '';
  const headers = sanitizeAndAttachSentomaruHeaders(request, {
    clientIp,
    asn: clientIp ? await asnFor(clientIp) : '',
    ja4: typeof event.client?.tlsJA4 === 'string' ? event.client.tlsJA4 : '',
    edgeSecret,
  });
  return send(new Request(request, { headers }), { backend });
}

// Fastly Compute entry point. The `fastly:*` modules exist only on Fastly, so they are loaded inside the listener, never at import time
// (the file is also imported by the Node tests). The secret comes from the Secret Store `sentomaru` (key `edge-secret`) and the ASN from
// Fastly geolocation; the backend is named `origin` in the service configuration.
if (typeof addEventListener === 'function' && typeof fastly !== 'undefined') {
  addEventListener('fetch', event => event.respondWith((async () => {
    const { SecretStore } = await import('fastly:secret-store');
    const { getGeolocationForIpAddress } = await import('fastly:geolocation');
    const secret = await new SecretStore('sentomaru').get('edge-secret');
    return handleSentomaruEdgeRequest(event, {
      fetch,
      edgeSecret: secret ? secret.plaintext() : '',
      asnFor: ip => String(getGeolocationForIpAddress(ip)?.as_number ?? ''),
    });
  })()));
}

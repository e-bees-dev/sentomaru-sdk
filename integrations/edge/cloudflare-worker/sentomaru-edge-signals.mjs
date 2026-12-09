// Plano 46 / W-B14 (#609): Complementary Cloudflare Worker signal connector for Sentomaru.
// Never acts as an inline WAF: forwards edge bot/TLS/ASN signals to the origin backend, which turns them into
// observe-only web signals (Sentomaru.AspNetCore SentomaruEdgeSignals). The origin trusts these headers ONLY when
// X-Sentomaru-Edge-Auth carries the shared secret this Worker reads from the secret binding SENTOMARU_EDGE_SECRET.
// Every client-sent X-Sentomaru-Edge-* header is removed first, so a client can never set one; the other X-Sentomaru-* headers
// (the SDK's session, tx-signature, location, operation...) belong to the app and pass untouched (contracts/web/edge-signals-v1.md).

export const EDGE_HEADERS = Object.freeze({
  PROVIDER: 'X-Sentomaru-Edge-Provider',
  AUTH: 'X-Sentomaru-Edge-Auth',
  JA4: 'X-Sentomaru-Edge-JA4',
  ASN: 'X-Sentomaru-Edge-ASN',
  BOT_SCORE: 'X-Sentomaru-Edge-Bot-Score',
});
// A Worker does not see which WAF rule matched, so no WAF rule header is stamped (a client-sent one is removed with the rest).

const JA4_FORMAT = /^[a-z0-9_]{1,64}$/;
/** The only prefix a connector removes and stamps. */
export const EDGE_PREFIX = 'x-sentomaru-edge-';

export function buildEdgeSignalHeaders(request, env = {}) {
  const cf = request?.cf ?? {};
  const headers = new Headers(request.headers);
  // Strip every client-sent X-Sentomaru-Edge-* header (the auth header included), and only those, before stamping Cloudflare metadata.
  for (const name of Array.from(headers.keys())) {
    if (name.toLowerCase().startsWith(EDGE_PREFIX)) headers.delete(name);
  }

  headers.set(EDGE_HEADERS.PROVIDER, 'cloudflare');
  const secret = typeof env?.SENTOMARU_EDGE_SECRET === 'string' ? env.SENTOMARU_EDGE_SECRET : '';
  if (secret) headers.set(EDGE_HEADERS.AUTH, secret);
  const ja4 = String(cf.botManagement?.ja4 ?? '').toLowerCase();
  if (JA4_FORMAT.test(ja4)) headers.set(EDGE_HEADERS.JA4, ja4);
  if (Number.isInteger(cf.asn) && cf.asn > 0) headers.set(EDGE_HEADERS.ASN, String(cf.asn));
  const score = cf.botManagement?.score;
  if (Number.isInteger(score) && score >= 1 && score <= 99) headers.set(EDGE_HEADERS.BOT_SCORE, String(score));
  return headers;
}

export default {
  async fetch(request, env) {
    const headers = buildEdgeSignalHeaders(request, env);
    return fetch(new Request(request, { headers }));
  },
};

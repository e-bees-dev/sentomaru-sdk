// Sentomaru web channel, gateway side, LABORATORY ONLY (docs/plano-final/42-detector-de-robo-web.md, lot R3; contract in docs/web/W20_BOT_COLLECTOR_DESIGN.md
// section 5): reads S5, S6 and S7 of docs/web/W19_BOT_SIGNALS_DESIGN.md in the CONSUMER's gateway and returns only booleans and one closed rhythm band in
// the object `sentomaru-gateway-signals/1`. It decides nothing, and no header value, address, agent string, TLS fingerprint or identifier leaves it.
// Every rule and threshold below is an initial, UNMEASURED choice: changing one is a new reader version with a bench report (W19 section 5).
//
// Rules this file keeps (and sentomaru-gateway-signals.test.mjs proves): off unless `enabled === true`; pure function, no storage, no network, no timer;
// a condition that cannot be read is `null`, never `false`; S6 is `null` unless the consumer itself terminates TLS AND a JA4 table for the family exists
// (the table starts empty, so S6 is `null` until a measured table is approved).

export const SCHEMA = 'sentomaru-gateway-signals/1';
export const READER_VERSION = '0.1.0';
export const RHYTHM_BANDS = Object.freeze(['baixo', 'medio', 'alto']);
// Requests per minute of one session in a short window: below 30 is `baixo`, below 120 is `medio`, otherwise `alto`. Initial values, not calibrated.
export const RHYTHM_LIMITS = Object.freeze({ medio: 30, alto: 120 });
export const MAX_WINDOW_SECONDS = 300;
// Lowest major version from which each family sends the Fetch Metadata headers (Chrome 76, Firefox 90, Safari 16.4, read here as 17).
const FETCH_METADATA_FROM = Object.freeze({ chromium: 76, firefox: 90, safari: 17 });
// Lowest major from which Chromium sends the `sec-ch-ua` client hint by default on a secure origin (Chrome 89).
const CLIENT_HINTS_FROM = 89;
const JA4 = /^[tq]\d{2}[di]\d{4}[a-z0-9]{2}_[0-9a-f]{12}_[0-9a-f]{12}$/;

/** Header names in lower case with their value; accepts a plain object or a list of [name, value] pairs (repeated names keep the first). */
function headerMap(headers) {
  const map = new Map();
  if (Array.isArray(headers)) {
    for (const pair of headers) {
      if (Array.isArray(pair) && typeof pair[0] === 'string' && typeof pair[1] === 'string' && !map.has(pair[0].toLowerCase())) map.set(pair[0].toLowerCase(), pair[1]);
    }
  } else if (headers && typeof headers === 'object') {
    for (const [name, value] of Object.entries(headers)) if (typeof value === 'string') map.set(name.toLowerCase(), value);
  }
  return map;
}

/** Declared family and major from the agent string: chromium, firefox or safari, or null when it is none of the three (no guess). */
export function declaredFamily(userAgent) {
  if (typeof userAgent !== 'string' || userAgent.length > 1024) return null;
  let m = /(?:Chrome|CriOS)\/(\d{1,4})\./.exec(userAgent);
  if (m) return { family: 'chromium', major: Number(m[1]) };
  m = /(?:Firefox|FxiOS)\/(\d{1,4})\./.exec(userAgent);
  if (m) return { family: 'firefox', major: Number(m[1]) };
  m = /Version\/(\d{1,4})(?:\.\d+)* (?:Mobile\/\S+ )?Safari\//.exec(userAgent);
  if (m) return { family: 'safari', major: Number(m[1]) };
  return null;
}

/** S5: true when the set of headers contradicts the declared family, false when every rule that applies holds, null when the family is unknown or no rule applies. */
function s5(map) {
  const declared = declaredFamily(map.get('user-agent'));
  if (!declared) return null;
  const verdicts = [];
  verdicts.push(!map.has('accept-language'));
  if (declared.major >= FETCH_METADATA_FROM[declared.family]) verdicts.push(!map.has('sec-fetch-site') || !map.has('sec-fetch-mode'));
  if (declared.family === 'chromium' && declared.major >= CLIENT_HINTS_FROM) verdicts.push(!map.has('sec-ch-ua'));
  if (declared.family !== 'chromium') verdicts.push(map.has('sec-ch-ua'));
  return verdicts.some(Boolean);
}

/** S6: JA4 against an approved table per family. `null` unless the consumer terminates TLS itself, the value is a well-formed JA4 and the table has the family. */
function s6(map, { tlsTerminatedHere, ja4, ja4Table }) {
  if (tlsTerminatedHere !== true || typeof ja4 !== 'string' || !JA4.test(ja4)) return null;
  const declared = declaredFamily(map.get('user-agent'));
  const known = declared && ja4Table && typeof ja4Table === 'object' ? ja4Table[declared.family] : undefined;
  if (!Array.isArray(known) || known.length === 0) return null;
  return !known.includes(ja4.split('_')[0]);
}

/** S7: rhythm band of one session from a count in a short window (1 to 300 seconds), or null. */
function s7({ count, windowSeconds } = {}) {
  if (!Number.isInteger(count) || count < 0 || !Number.isFinite(windowSeconds) || windowSeconds < 1 || windowSeconds > MAX_WINDOW_SECONDS) return null;
  const perMinute = (count * 60) / windowSeconds;
  return perMinute >= RHYTHM_LIMITS.alto ? 'alto' : perMinute >= RHYTHM_LIMITS.medio ? 'medio' : 'baixo';
}

/** The result object, or null when the reader is off. Nothing from the input is copied into it. */
export function readGatewaySignals({ enabled = false, headers, tlsTerminatedHere = false, ja4 = null, ja4Table = {}, rhythm } = {}) {
  if (enabled !== true) return null;
  const map = headerMap(headers);
  return {
    schema: SCHEMA,
    reader: READER_VERSION,
    signals: { s5: map.size === 0 ? null : s5(map), s6: s6(map, { tlsTerminatedHere, ja4, ja4Table }), s7: s7(rhythm) },
  };
}

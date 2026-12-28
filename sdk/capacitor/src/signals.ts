// The value of the `x-sentomaru-signals` header, built from the snapshot `collectSignalsSnapshot` replies, in the wire format the
// server validates (signals-observation-schema-v1). Same text as SignalsHeader.Build (.NET), SignalsSnapshot.headerValue (iOS) and
// SignalsHeader.encode (Android): members in a fixed order, detail keys sorted ordinally, printable ASCII only (anything else escaped
// as \uXXXX), instants in UTC ISO-8601 with milliseconds, `state` in capitals, the bridge's `data` named `detail`. Longer than
// SIGNALS_HEADER_MAX is an error, never cut. Not a bridge method (the facade keeps one function per contract method): a helper over
// `collectSignalsSnapshot`. The header must be passed to `sign` in `optional` (that is what covers it by the signature) and sent
// on the request unchanged; `signRequestWithSignals` does both steps.
import { type SignalsSnapshot, type SignRequest, SentomaruError } from './types.ts';

export const SIGNALS_HEADER_NAME = 'x-sentomaru-signals';
export const SIGNALS_HEADER_MAX = 4096;
/** contracts/sdk/signals-catalog-v1.json "version" (a test keeps them equal). */
export const SIGNALS_CATALOG_VERSION = '1.28.0';

const WIRE_STATE: Record<string, string> = {
  detected: 'DETECTED', not_detected: 'NOT_DETECTED', unknown: 'UNKNOWN', unsupported: 'UNSUPPORTED', error: 'ERROR',
};

function quote(text: string): string {
  let out = '"';
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c === 0x22) out += '\\"';
    else if (c === 0x5c) out += '\\\\';
    else if (c >= 0x20 && c <= 0x7e) out += text[i];
    else if (c < 0x20 || c === 0x7f) throw new SentomaruError('InvalidRequest:HEADER_VALUE', 'control character in signals header');
    else out += '\\u' + c.toString(16).padStart(4, '0');
  }
  return out + '"';
}

function instant(text: unknown): string {
  const ms = typeof text === 'string' ? Date.parse(text) : NaN;
  if (Number.isNaN(ms)) throw new SentomaruError('ChannelError', 'signals: instant is not ISO-8601');
  return new Date(ms).toISOString(); // YYYY-MM-DDTHH:mm:ss.sssZ
}

export function buildSignalsHeader(snapshot: SignalsSnapshot): string {
  if (!snapshot || !Array.isArray(snapshot.observations)) throw new SentomaruError('ChannelError', 'signals: snapshot without observations');
  const duration = Number.isFinite(snapshot.durationMs) ? Math.max(0, Math.trunc(snapshot.durationMs)) : 0;
  const observations = snapshot.observations.map((o) => {
    const wire = WIRE_STATE[o.state];
    if (!wire) throw new SentomaruError('ChannelError', 'signals: unknown state');
    const data = o.data ?? {};
    const keys = Object.keys(data).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)); // UTF-16 code unit order, as StringComparer.Ordinal
    const detail = keys.map((k) => {
      if (typeof data[k] !== 'string') throw new SentomaruError('ChannelError', 'signals: data is not text');
      return quote(k) + ':' + quote(data[k]);
    }).join(',');
    return '{"capabilityId":' + quote(o.capabilityId) + ',"version":' + quote(o.version) + ',"state":' + quote(wire) + ',"source":' + quote(o.source) +
      ',"observedAt":' + quote(instant(o.observedAt)) + ',"detail":{' + detail + '}}';
  });
  const value = '{"catalogVersion":' + quote(SIGNALS_CATALOG_VERSION) + ',"collectedAt":' + quote(instant(snapshot.collectedAt)) +
    ',"durationMs":' + duration + ',"observations":[' + observations.join(',') + ']}';
  if (value.length > SIGNALS_HEADER_MAX) throw new SentomaruError('InvalidRequest:HEADER_VALUE', 'signals header longer than ' + SIGNALS_HEADER_MAX);
  return value;
}

/** The `optional` map for `sign`: the caller's own entries plus this header. The caller may not bring its own. */
export function mergeSignalsOptional(optional: Record<string, string> | undefined, headerValue: string): Record<string, string> {
  const map: Record<string, string> = {};
  for (const [k, v] of Object.entries(optional ?? {})) {
    if (k.toLowerCase() === SIGNALS_HEADER_NAME) throw new SentomaruError('InvalidRequest:HEADER_NAME', SIGNALS_HEADER_NAME + ' is already in optional');
    map[k] = v;
  }
  map[SIGNALS_HEADER_NAME] = headerValue;
  return map;
}

export interface SignalsHeaderOptions {
  /** Asks the native layer for the RASP signals as well. */
  rasp?: boolean;
  /** SHA-256 digests (hex) of the signing certificates the app expects; the native layer compares them with the installed one. */
  expectedSignerDigests?: string[];
  /** Plan 44: the same options as `collectSignalsSnapshot` (`session`, `screen`, `deviceThreat`), passed as given. */
  session?: boolean;
  screen?: boolean;
  deviceThreat?: { riskyAccessibilityPackages?: string[]; knownInputMethodPackages?: string[] };
  virtualized?: boolean;
}

interface SnapshotSource { collectSignalsSnapshot(o?: SignalsHeaderOptions): Promise<SignalsSnapshot> }
interface SignSource extends SnapshotSource { sign(r: SignRequest): Promise<Record<string, string>> }

/** Collects a snapshot and returns the value of `x-sentomaru-signals`. */
export async function signalsHeader(sdk: SnapshotSource, options: SignalsHeaderOptions = {}): Promise<string> {
  return buildSignalsHeader(await sdk.collectSignalsSnapshot({
    rasp: options.rasp, expectedSignerDigests: options.expectedSignerDigests,
    session: options.session, screen: options.screen, deviceThreat: options.deviceThreat,
    virtualized: options.virtualized,
  }));
}

/** Collects a snapshot, signs the request with the header in `optional` and returns the headers to send: the signed ones plus the header itself. */
export async function signRequestWithSignals(sdk: SignSource, request: SignRequest, options: SignalsHeaderOptions = {}): Promise<Record<string, string>> {
  const header = await signalsHeader(sdk, options);
  const signed = await sdk.sign({ ...request, optional: mergeSignalsOptional(request.optional, header) });
  return { ...signed, [SIGNALS_HEADER_NAME]: header };
}

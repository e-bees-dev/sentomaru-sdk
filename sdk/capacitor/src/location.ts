// #840 (w220-3a): the opt-in geo header `x-sentomaru-location` (contracts/policy/geo-condition-v1.md), the same text as
// SentomaruLocationHeader (Android), SentomaruLocationSharing (Dart) and the iOS SDK. Pure JavaScript: this layer has no native
// location code, never asks for the location permission and never declares it. The position comes from a source the APP gives
// (the location library it already uses, read only while it holds the permission), and is kept in memory only.
// Not a bridge method: the value goes in `optional` of `sign`, where the native core covers it by the request signature (integrity
// in transit only: the header is a declaration of the app and never proves where the user is; a simulated location is not detected).
import { SentomaruError } from './types.ts';

export const LOCATION_HEADER_NAME = 'x-sentomaru-location';
/** Largest header value the server reads (a longer one is read as not declared). */
export const LOCATION_HEADER_MAX_BYTES = 128;

/** One position, as the operating system gave it. */
export interface LocationFix {
  latitude: number;
  longitude: number;
  /** Horizontal accuracy in meters as the OS reports it; absent or null when unknown. */
  accuracyMeters?: number | null;
}

/** Where the position comes from. Return null when there is none (no permission, no recent fix). It must not ask the user for anything. */
export type LocationSource = () => Promise<LocationFix | null | undefined> | LocationFix | null | undefined;

export interface LocationSharing {
  source: LocationSource;
  /** Limits the header to the named operations; absent = every signed one. */
  operations?: readonly string[];
}

function degrees(value: number): string {
  let text = value.toFixed(5);
  if (text.includes('.')) text = text.replace(/0+$/, '').replace(/\.$/, '');
  return text === '-0' ? '0' : text;
}

/**
 * `{"latitude":-23.55,"longitude":-46.63,"accuracyMeters":25}`, at most 128 bytes; null when the fix is outside the contract's ranges
 * or would not fit (the header is then left out). Five decimals (about 1 m), plain notation, accuracy rounded up.
 */
export function encodeLocationHeader(fix: LocationFix): string | null {
  const { latitude: lat, longitude: lon } = fix;
  if (typeof lat !== 'number' || typeof lon !== 'number') return null;
  if (!Number.isFinite(lat) || !Number.isFinite(lon) || lat < -90 || lat > 90 || lon < -180 || lon > 180) return null;
  let accuracy: number | undefined;
  const meters = fix.accuracyMeters;
  if (meters !== undefined && meters !== null) {
    if (typeof meters !== 'number' || !Number.isFinite(meters) || meters < 0 || meters > 100000) return null;
    accuracy = Math.ceil(meters);
  }
  const json = `{"latitude":${degrees(lat)},"longitude":${degrees(lon)}${accuracy === undefined ? '' : `,"accuracyMeters":${accuracy}`}}`;
  return new TextEncoder().encode(json).length <= LOCATION_HEADER_MAX_BYTES ? json : null;
}

/** The header value for `operation`, or null (the header is then left out). Never throws: a failing source costs only the header. */
export async function locationHeaderFor(sharing: LocationSharing, operation: string): Promise<string | null> {
  if (sharing.operations !== undefined && !sharing.operations.includes(operation)) return null;
  try {
    const fix = await sharing.source();
    return fix === null || fix === undefined ? null : encodeLocationHeader(fix);
  } catch {
    return null;
  }
}

/** The `optional` of `sign`: the caller's entries plus this header (a null value leaves it out). The caller cannot bring its own. */
export function mergeLocationOptional(optional: Record<string, string> | undefined, headerValue: string | null): Record<string, string> | undefined {
  const map: Record<string, string> = {};
  for (const [k, v] of Object.entries(optional ?? {})) {
    if (k.toLowerCase() === LOCATION_HEADER_NAME) throw new SentomaruError('InvalidRequest:HEADER_NAME', `${LOCATION_HEADER_NAME} is already in optional`);
    map[k] = v;
  }
  if (headerValue === null) return optional === undefined ? undefined : map;
  map[LOCATION_HEADER_NAME] = headerValue;
  return map;
}

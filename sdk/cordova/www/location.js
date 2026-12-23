// #840 (w220-3a): the opt-in geo header `x-sentomaru-location`, the same as sdk/capacitor/src/location.ts written as plain CommonJS
// (a Cordova js-module is not compiled). Pure JavaScript: no native location code, never asks for the location permission. The
// position comes from a source the APP gives, and is kept in memory only. Not a bridge method: the value goes in `optional` of `sign`.
'use strict';
const { SentomaruError } = require('./bridge');

const LOCATION_HEADER_NAME = 'x-sentomaru-location';
const LOCATION_HEADER_MAX_BYTES = 128;

function degrees(value) {
  let text = value.toFixed(5);
  if (text.includes('.')) text = text.replace(/0+$/, '').replace(/\.$/, '');
  return text === '-0' ? '0' : text;
}

/** `{"latitude":-23.55,"longitude":-46.63,"accuracyMeters":25}`, at most 128 bytes; null when out of the contract's ranges or too long. */
function encodeLocationHeader(fix) {
  const lat = fix && fix.latitude;
  const lon = fix && fix.longitude;
  if (typeof lat !== 'number' || typeof lon !== 'number') return null;
  if (!Number.isFinite(lat) || !Number.isFinite(lon) || lat < -90 || lat > 90 || lon < -180 || lon > 180) return null;
  let accuracy;
  const meters = fix.accuracyMeters;
  if (meters !== undefined && meters !== null) {
    if (typeof meters !== 'number' || !Number.isFinite(meters) || meters < 0 || meters > 100000) return null;
    accuracy = Math.ceil(meters);
  }
  const json = `{"latitude":${degrees(lat)},"longitude":${degrees(lon)}${accuracy === undefined ? '' : `,"accuracyMeters":${accuracy}`}}`;
  return new TextEncoder().encode(json).length <= LOCATION_HEADER_MAX_BYTES ? json : null;
}

/** The header value for `operation`, or null. Never throws: a failing source costs only the header. */
async function locationHeaderFor(sharing, operation) {
  if (sharing.operations !== undefined && !sharing.operations.includes(operation)) return null;
  try {
    const fix = await sharing.source();
    return fix === null || fix === undefined ? null : encodeLocationHeader(fix);
  } catch {
    return null;
  }
}

/** The `optional` of `sign`: the caller's entries plus this header (null leaves it out). The caller cannot bring its own. */
function mergeLocationOptional(optional, headerValue) {
  const map = {};
  for (const [k, v] of Object.entries(optional ?? {})) {
    if (k.toLowerCase() === LOCATION_HEADER_NAME) throw new SentomaruError('InvalidRequest:HEADER_NAME', `${LOCATION_HEADER_NAME} is already in optional`);
    map[k] = v;
  }
  if (headerValue === null) return optional === undefined ? undefined : map;
  map[LOCATION_HEADER_NAME] = headerValue;
  return map;
}

module.exports = { LOCATION_HEADER_NAME, LOCATION_HEADER_MAX_BYTES, encodeLocationHeader, locationHeaderFor, mergeLocationOptional };

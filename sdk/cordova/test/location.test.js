// #840 (w220-3a): the opt-in `x-sentomaru-location` helpers, the same cases as the Dart plugin's test/sentomaru_location_test.dart
// (format, 128-byte limit, off by default, a failing source costs only the header). Host test, no device.
'use strict';
const assert = require('node:assert/strict');
const test = require('node:test');
const {
  encodeLocationHeader, LOCATION_HEADER_MAX_BYTES, LOCATION_HEADER_NAME, locationHeaderFor, mergeLocationOptional,
} = require('../www/location.js');
const { SentomaruError } = require('../www/bridge.js');

test('the contract json', () => {
  assert.equal(encodeLocationHeader({ latitude: -23.55, longitude: -46.63, accuracyMeters: 25 }), '{"latitude":-23.55,"longitude":-46.63,"accuracyMeters":25}');
  assert.equal(LOCATION_HEADER_NAME, 'x-sentomaru-location');
  assert.equal(LOCATION_HEADER_MAX_BYTES, 128);
});

test('accuracy rounds up and is optional; five decimals, plain notation', () => {
  assert.equal(encodeLocationHeader({ latitude: 1, longitude: 2.5, accuracyMeters: 12.2 }), '{"latitude":1,"longitude":2.5,"accuracyMeters":13}');
  assert.equal(encodeLocationHeader({ latitude: 1, longitude: 2 }), '{"latitude":1,"longitude":2}');
  assert.equal(encodeLocationHeader({ latitude: 0.000012, longitude: -0.000012, accuracyMeters: 0 }), '{"latitude":0.00001,"longitude":-0.00001,"accuracyMeters":0}');
  assert.equal(encodeLocationHeader({ latitude: -0.0000001, longitude: 0 }), '{"latitude":0,"longitude":0}');
  assert.equal(encodeLocationHeader({ latitude: 1e-9, longitude: 1e21 > 0 ? 180 : 0 }), '{"latitude":0,"longitude":180}');
});

test('worst case stays within 128 bytes', () => {
  const value = encodeLocationHeader({ latitude: -89.12345, longitude: -179.12345, accuracyMeters: 99999.5 });
  assert.ok(new TextEncoder().encode(value).length <= LOCATION_HEADER_MAX_BYTES);
});

test('out of range or not finite is left out', () => {
  const bad = [
    { latitude: 90.1, longitude: 0 }, { latitude: -90.1, longitude: 0 }, { latitude: 0, longitude: 180.1 }, { latitude: 0, longitude: -180.1 },
    { latitude: Number.NaN, longitude: 0 }, { latitude: 0, longitude: Number.POSITIVE_INFINITY },
    { latitude: 0, longitude: 0, accuracyMeters: -1 }, { latitude: 0, longitude: 0, accuracyMeters: 100001 }, { latitude: 0, longitude: 0, accuracyMeters: Number.NaN },
    { latitude: '1', longitude: 0 },
  ];
  for (const fix of bad) assert.equal(encodeLocationHeader(fix), null, JSON.stringify(fix));
});

test('operations limit the header; a failing source costs only the header', async () => {
  const sharing = { source: async () => ({ latitude: 1, longitude: 2 }), operations: ['evaluate'] };
  assert.notEqual(await locationHeaderFor(sharing, 'evaluate'), null);
  assert.equal(await locationHeaderFor(sharing, 'submit'), null);
  assert.equal(await locationHeaderFor({ source: () => { throw new Error('boom'); } }, 'evaluate'), null);
  assert.equal(await locationHeaderFor({ source: async () => null }, 'evaluate'), null);
  assert.notEqual(await locationHeaderFor({ source: () => ({ latitude: 1, longitude: 2 }) }, 'any'), null);
});

test('mergeLocationOptional adds the header to the caller\'s entries, leaves it out for null and refuses the caller\'s own', () => {
  assert.deepEqual(mergeLocationOptional({ a: 'b' }, '{"latitude":1,"longitude":2}'), { a: 'b', 'x-sentomaru-location': '{"latitude":1,"longitude":2}' });
  assert.deepEqual(mergeLocationOptional({ a: 'b' }, null), { a: 'b' });
  assert.equal(mergeLocationOptional(undefined, null), undefined);
  assert.throws(() => mergeLocationOptional({ 'X-Sentomaru-Location': '{}' }, '{}'), (e) => e instanceof SentomaruError && e.code === 'InvalidRequest:HEADER_NAME');
});

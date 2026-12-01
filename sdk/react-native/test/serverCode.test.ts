// Issue Sentomaru#401: the server's own refusal code behind a ServerRejected:* failure, when the bridge's message
// carried one. Same shape as the Flutter plugin's SentomaruException.serverCode and Android's
// EnrollmentError.ServerRejected.serverCode.
import assert from 'node:assert/strict';
import test from 'node:test';
import { SentomaruError } from '../src/types.ts';

test('serverCode reads the bridge suffix for a ServerRejected code', () => {
  const e = new SentomaruError('ServerRejected:INVALID', 'ServerRejected:INVALID server-code=hardware-not-proven');
  assert.equal(e.serverCode, 'hardware-not-proven');
  assert.equal(e.code, 'ServerRejected:INVALID', 'code is unchanged');
  assert.equal(e.message, 'ServerRejected:INVALID server-code=hardware-not-proven', 'message is unchanged');
});

test('serverCode is null without the suffix, for a non-ServerRejected code, and for free text', () => {
  assert.equal(new SentomaruError('ServerRejected:INVALID', 'ServerRejected:INVALID').serverCode, null, 'no suffix at all');
  assert.equal(new SentomaruError('NotEnrolled', 'NotEnrolled server-code=hardware-not-proven').serverCode, null,
    'only a ServerRejected:* code ever carries one, whatever the message says');
  assert.equal(new SentomaruError('ServerRejected:INVALID', 'ServerRejected:INVALID server-code=HARDWARE NOT PROVEN').serverCode, null,
    'free text (upper case, a space) is never kept, same bound as the Kotlin/Swift safeServerCode');
  assert.equal(new SentomaruError('ServerRejected:INVALID').serverCode, null, 'default message is just the code, no suffix');
});

test('serverCode is read from the end of the message only, never a coincidental substring', () => {
  const e = new SentomaruError('ServerRejected:INVALID', 'server-code=not-at-the-end server-code=the-real-one');
  assert.equal(e.serverCode, 'the-real-one');
});

// L18 (28/11): the server's attestationReason behind a 422 hardware-not-proven, written by the bridge before server-code=.
test('attestationReason reads the token the bridge writes before server-code, and server-code still reads from the end', () => {
  const e = new SentomaruError('ServerRejected:INVALID', 'ServerRejected:INVALID attestation-reason=app_id_mismatch server-code=hardware-not-proven');
  assert.equal(e.attestationReason, 'app_id_mismatch');
  assert.equal(e.serverCode, 'hardware-not-proven', 'the end-anchored parser keeps working');
});

test('attestationReason is null for an older server or bridge (no token), for other codes, and for free text', () => {
  assert.equal(new SentomaruError('ServerRejected:INVALID', 'ServerRejected:INVALID server-code=hardware-not-proven').attestationReason, null, 'message without the token');
  assert.equal(new SentomaruError('ServerRejected:INVALID').attestationReason, null);
  assert.equal(new SentomaruError('NotEnrolled', 'NotEnrolled attestation-reason=app_id_mismatch').attestationReason, null, 'only ServerRejected:*');
  assert.equal(new SentomaruError('ServerRejected:INVALID', 'x attestation-reason=Call-0800 server-code=hardware-not-proven').attestationReason, null, 'free text is never kept');
  assert.equal(new SentomaruError('ServerRejected:INVALID', 'x attestation-reason=app_id_mismatch_').attestationReason, 'app_id_mismatch_', 'underscore token bound');
});

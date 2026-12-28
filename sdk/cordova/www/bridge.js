// the facade for Cordova, the same as sdk/capacitor/src/bridge.ts and sdk/react-native/src/bridge.ts written as plain CommonJS
// (a Cordova js-module is not compiled). One function per method of contracts/sdk/hybrid-bridge-v1.json; each only shapes its
// arguments with the contract's names, passes them to the single native `call` and maps a rejection to SentomaruError. No default,
// no retry, no decision of its own. The only conversions are the ones JavaScript forces: `body` and `sealedLoad` bytes travel as Base64.
// test/bridge.test.js drives this file and the TypeScript one from the contract and requires the same native calls and the same results.
'use strict';

class SentomaruError extends Error {
  constructor(code, message) {
    super(message ?? code);
    this.name = 'SentomaruError';
    this.code = code;
  }
}

const toBase64 = (bytes) => {
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
};
const fromBase64 = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));

// Plano 43, lacuna 8: `sdkWrapper` is the layer's own name (set by sentomaru.js, never by the app); absent = not declared.
function createSentomaru(native, sdkWrapper) {
  async function call(method, args = {}) {
    try {
      return await native.call(method, args);
    } catch (e) {
      throw new SentomaruError(typeof e?.code === 'string' ? e.code : 'ChannelError', typeof e?.message === 'string' ? e.message : undefined);
    }
  }
  return {
    initialize: (o) => call('initialize', {
      organization: o.organization, app: o.app, environment: o.environment, enrollmentUrl: o.enrollmentUrl,
      allowedHosts: o.allowedHosts, rotationGracePeriodDays: o.rotationGracePeriodDays,
      playIntegrityCloudProjectNumber: o.playIntegrityCloudProjectNumber, renewalUrl: o.renewalUrl,
      reattestationChallengeUrl: o.reattestationChallengeUrl, reattestationSubmitUrl: o.reattestationSubmitUrl,
      reattestationMinIntervalSeconds: o.reattestationMinIntervalSeconds,
      sdkWrapper,
    }),
    state: () => call('state'),
    reenrollmentReason: () => call('reenrollmentReason'),
    enroll: (o) => call('enroll', { challenge: o.challenge, strongBox: o.strongBox, requiresHardware: o.requiresHardware }),
    rotate: (o) => call('rotate', { challenge: o.challenge, strongBox: o.strongBox, requiresHardware: o.requiresHardware }),
    sign: (r) => call('sign', {
      method: r.method, targetUri: r.targetUri, operation: r.operation,
      body: r.body === undefined ? undefined : toBase64(r.body), optional: r.optional,
    }),
    reset: () => call('reset'),
    collectSignals: () => call('collectSignals'),
    collectSignalsSnapshot: (o = {}) => call('collectSignalsSnapshot', {
      rasp: o.rasp, expectedSignerDigests: o.expectedSignerDigests, session: o.session, screen: o.screen, deviceThreat: o.deviceThreat, nativeHook: o.nativeHook, virtualized: o.virtualized,
    }),
    sessionId: () => call('sessionId'),
    renewSession: (expectedSessionId) => call('renewSession', { expectedSessionId }),
    reattestationDue: () => call('reattestationDue'),
    reattestIfDue: (strongBox) => call('reattestIfDue', { strongBox }),
    reattest: (strongBox) => call('reattest', { strongBox }),
    sealedConfigure: (o = {}) => call('sealedConfigure', { allowPlainFallback: o.allowPlainFallback, plainStringsKey: o.plainStringsKey }),
    sealedLoad: async (key) => fromBase64(await call('sealedLoad', { key })),
    sealedString: (key) => call('sealedString', { key }),
    // Plano 44: Android marks the open screen (touches feed overlay, injected_touch and the BehaviorMonitor; `secure` absent = true
    // adds FLAG_SECURE) and loads the signed list `known_malware` reads. iOS has none of these detectors: it checks the id and does nothing.
    markScreen: (screen, secure) => call('markScreen', { screen, secure }),
    unmarkScreen: (screen) => call('unmarkScreen', { screen }),
    updateMalwareList: (json, publicKey) => call('updateMalwareList', { json, publicKey: toBase64(publicKey) }),

    // #840 (w220-3a), `androidExtensions` of the contract: Android and (w221-4) iOS. Same as the TypeScript facades.
    txIsEnrolled: () => call('txIsEnrolled'),
    txDiscard: () => call('txDiscard'),
    txKeyCreate: async (o) => fromBase64(await call('txKeyCreate', { challenge: o.challenge, biometricOnly: o.biometricOnly, strongBox: o.strongBox })),
    txKeyCommit: () => call('txKeyCommit'),
    txKeyAbort: () => call('txKeyAbort'),
    txSign: (o) => call('txSign', {
      operationId: o.operationId, body: toBase64(o.body), reason: o.reason, cancelLabel: o.cancelLabel, biometricOnly: o.biometricOnly,
    }),
    txConfirmAndSign: (o) => call('txConfirmAndSign', {
      operationId: o.operationId, body: toBase64(o.body), summary: o.summary, texts: o.texts, reason: o.reason,
      cancelLabel: o.cancelLabel, biometricOnly: o.biometricOnly,
    }),
    offlineSeal: (o) => call('offlineSeal', { permit: o.permit, operationDigest: toBase64(o.operationDigest) }),
    offlineReconcileBody: async (o) => fromBase64(await call('offlineReconcileBody', { permit: o.permit, seals: o.seals })),
  };
}

/** The Cordova entry: `exec(success, failure, service, action, args)`. The native action `call` takes [method, args] and answers {value}. */
function fromExec(exec) {
  return {
    call: (method, args) => new Promise((resolve, reject) => {
      exec((reply) => resolve(reply?.value ?? null), (error) => reject(error), 'Sentomaru', 'call', [method, args]);
    }),
  };
}

module.exports = { createSentomaru, fromExec, SentomaruError };

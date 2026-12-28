// the typed facade (same as sdk/react-native/src/bridge.ts; the contract test keeps them equal). One function per method of hybrid-bridge-v1; each only shapes its arguments with the contract's
// names, passes them to the single native `call` and maps a rejection to SentomaruError. No default, no retry, no
// decision of its own (the contract: "a hybrid layer adds no method, no default and no retry"). The only conversions are
// the ones JavaScript forces: `body` and `sealedLoad` bytes travel as Base64 (so do the `androidExtensions` bytes).
import {
  type ConfirmAndSignOptions, type EnrollOptions, type OfflineReconcileOptions, type OfflineSeal, type OfflineSealOptions,
  type TransactionKeyCreateOptions, type TransactionPromptOptions, type Grant, type InitializeOptions, type NativeSentomaru, type ReattestationOutcome,
  type SealedOptions, type SignalObservation, type SignalsSnapshot, type SignedHeaders, type SignRequest,
  type SnapshotOptions, SentomaruError,
} from './types.ts';

const toBase64 = (bytes: Uint8Array): string => {
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
};
const BASE64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
// Canonical RFC 4648 section 4 only (contract: "a reader refuses any other text as ChannelError"): standard alphabet, padding, no whitespace,
// no non-zero trailing bits. `atob` alone would accept whitespace, missing padding and non-zero trailing bits.
const fromBase64 = (text: string): Uint8Array => {
  if (typeof text !== 'string' || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(text)) {
    throw new SentomaruError('ChannelError', 'bytes: not canonical Base64');
  }
  const pad = text.endsWith('==') ? 2 : text.endsWith('=') ? 1 : 0;
  if (pad > 0 && (BASE64_ALPHABET.indexOf(text[text.length - pad - 1]) & (pad === 2 ? 0x0f : 0x03)) !== 0) {
    throw new SentomaruError('ChannelError', 'bytes: non-zero trailing bits in Base64');
  }
  return Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
};

/** Plano 43, lacuna 8: `sdkWrapper` is the layer's own name (set by its `index.ts`, never by the app); absent = not declared. */
export function createSentomaru(native: NativeSentomaru, sdkWrapper?: 'react_native' | 'capacitor') {
  async function call<T>(method: string, args: Record<string, unknown> = {}): Promise<T> {
    try {
      return (await native.call(method, args)) as T;
    } catch (e) {
      const err = e as { code?: unknown; message?: unknown };
      throw new SentomaruError(typeof err.code === 'string' ? err.code : 'ChannelError', typeof err.message === 'string' ? err.message : undefined);
    }
  }
  return {
    initialize: (o: InitializeOptions) => call<void>('initialize', {
      organization: o.organization, app: o.app, environment: o.environment, enrollmentUrl: o.enrollmentUrl,
      allowedHosts: o.allowedHosts, rotationGracePeriodDays: o.rotationGracePeriodDays,
      playIntegrityCloudProjectNumber: o.playIntegrityCloudProjectNumber, renewalUrl: o.renewalUrl,
      reattestationChallengeUrl: o.reattestationChallengeUrl, reattestationSubmitUrl: o.reattestationSubmitUrl,
      reattestationMinIntervalSeconds: o.reattestationMinIntervalSeconds,
      sdkWrapper,
    }),
    state: () => call<string>('state'),
    reenrollmentReason: () => call<string | null>('reenrollmentReason'),
    enroll: (o: EnrollOptions) => call<Grant>('enroll', { challenge: o.challenge, strongBox: o.strongBox, requiresHardware: o.requiresHardware }),
    rotate: (o: EnrollOptions) => call<Grant>('rotate', { challenge: o.challenge, strongBox: o.strongBox, requiresHardware: o.requiresHardware }),
    sign: (r: SignRequest) => call<SignedHeaders>('sign', {
      method: r.method, targetUri: r.targetUri, operation: r.operation,
      body: r.body === undefined ? undefined : toBase64(r.body), optional: r.optional,
    }),
    reset: () => call<void>('reset'),
    collectSignals: () => call<SignalObservation[]>('collectSignals'),
    collectSignalsSnapshot: (o: SnapshotOptions = {}) => call<SignalsSnapshot>('collectSignalsSnapshot', {
      rasp: o.rasp, expectedSignerDigests: o.expectedSignerDigests, session: o.session, screen: o.screen, deviceThreat: o.deviceThreat, nativeHook: o.nativeHook, virtualized: o.virtualized,
    }),
    sessionId: () => call<string | null>('sessionId'),
    renewSession: (expectedSessionId?: string) => call<string>('renewSession', { expectedSessionId }),
    reattestationDue: () => call<boolean>('reattestationDue'),
    reattestIfDue: (strongBox?: boolean) => call<ReattestationOutcome>('reattestIfDue', { strongBox }),
    reattest: (strongBox?: boolean) => call<ReattestationOutcome>('reattest', { strongBox }),
    sealedConfigure: (o: SealedOptions = {}) => call<void>('sealedConfigure', {
      allowPlainFallback: o.allowPlainFallback, plainStringsKey: o.plainStringsKey,
    }),
    sealedLoad: async (key: string) => fromBase64(await call<string>('sealedLoad', { key })),
    sealedString: (key: string) => call<string>('sealedString', { key }),
    // Plano 44: Android marks the open screen (touches feed overlay, injected_touch and the BehaviorMonitor; `secure` absent = true
    // adds FLAG_SECURE) and loads the signed list `known_malware` reads. iOS has none of these detectors: it checks the id and does nothing.
    markScreen: (screen: string, secure?: boolean) => call<void>('markScreen', { screen, secure }),
    unmarkScreen: (screen: string) => call<void>('unmarkScreen', { screen }),
    updateMalwareList: (json: string, publicKey: Uint8Array) => call<void>('updateMalwareList', { json, publicKey: toBase64(publicKey) }),

    // #840 (w220-3a), `androidExtensions` of the contract; iOS too from w221-4 (the same names and codes; `txKeyCreate` replies the
    // key's SPKI there, and `challenge`, `strongBox` and `cancelLabel` are ignored). The facade adds no default
    // here either: an absent `biometricOnly`, `strongBox`, `reason` or `cancelLabel` goes as undefined and the native core decides.
    txIsEnrolled: () => call<boolean>('txIsEnrolled'),
    txDiscard: () => call<void>('txDiscard'),
    /** The enrollment request body for `POST transaction-keys`; the key replaces the one the server holds only after `txKeyCommit`. */
    txKeyCreate: async (o: TransactionKeyCreateOptions) =>
      fromBase64(await call<string>('txKeyCreate', { challenge: o.challenge, biometricOnly: o.biometricOnly, strongBox: o.strongBox })),
    txKeyCommit: () => call<void>('txKeyCommit'),
    txKeyAbort: () => call<void>('txKeyAbort'),
    txSign: (o: TransactionPromptOptions) => call<string>('txSign', {
      operationId: o.operationId, body: toBase64(o.body), reason: o.reason, cancelLabel: o.cancelLabel, biometricOnly: o.biometricOnly,
    }),
    txConfirmAndSign: (o: ConfirmAndSignOptions) => call<string>('txConfirmAndSign', {
      operationId: o.operationId, body: toBase64(o.body), summary: o.summary, texts: o.texts, reason: o.reason,
      cancelLabel: o.cancelLabel, biometricOnly: o.biometricOnly,
    }),
    offlineSeal: (o: OfflineSealOptions) => call<OfflineSeal>('offlineSeal', { permit: o.permit, operationDigest: toBase64(o.operationDigest) }),
    offlineReconcileBody: async (o: OfflineReconcileOptions) =>
      fromBase64(await call<string>('offlineReconcileBody', { permit: o.permit, seals: o.seals })),
  };
}

export type Sentomaru = ReturnType<typeof createSentomaru>;
export { SentomaruError };

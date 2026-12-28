// types of the Capacitor layer. Names and arguments are those of contracts/sdk/hybrid-bridge-v1.json;
// nothing here is logic. Shapes of replies are the ones the shared Kotlin bridge (sdk/hybrid-core) returns.

export interface InitializeOptions {
  organization: string;
  app: string;
  environment: string;
  enrollmentUrl: string;
  allowedHosts: string[];
  rotationGracePeriodDays?: number;
  playIntegrityCloudProjectNumber?: number;
  renewalUrl?: string;
  reattestationChallengeUrl?: string;
  reattestationSubmitUrl?: string;
  reattestationMinIntervalSeconds?: number;
}

/**
 * The challenge the app's backend issued, exactly the shape the shared bridge decodes (`SentomaruBridge.parseChallenge` in
 * sdk/hybrid-core, `HybridBridge` in sdk/ios-hybrid-core). A bare string is refused by the native layer as malformed;
 * `EnrollOptions.challenge` was typed `string` until 1.0.0-rc.1 (same fix as sdk/react-native/src/types.ts).
 */
export interface EnrollmentChallenge {
  id: string;
  token: string;
  expiresAtEpochMs: number;
  attestationChallengeB64: string;
}

export interface EnrollOptions {
  challenge: EnrollmentChallenge;
  strongBox?: boolean;
  requiresHardware?: boolean;
}

export interface Grant {
  installationId: string;
  keyId: string;
  sessionId: string;
  hardwareStatus: string;
  attestationStatus: string;
}

export interface SignRequest {
  method: string;
  targetUri: string;
  operation: string;
  /** Request body bytes; crosses the bridge as Base64 (JavaScript has no byte array on it). */
  body?: Uint8Array;
  /** Extra signed headers; every key and value must be a string. */
  optional?: Record<string, string>;
}

/** The headers the app puts on its request. */
export type SignedHeaders = Record<string, string>;

export interface SignalObservation {
  capabilityId: string;
  version: string;
  state: string;
  source: string;
  observedAt: string;
  data?: Record<string, string>;
}

export interface SignalsSnapshot {
  collectedAt: string;
  durationMs: number;
  observations: SignalObservation[];
}

export interface SnapshotOptions {
  rasp?: boolean;
  expectedSignerDigests?: string[];
  /** Adds `location_mock` (Android) and `call_active` (Android and iOS). */
  session?: boolean;
  /** Adds `screen_capture` and `screen_shared`; on iOS `screen_capture` counts the screenshots taken with a screen marked by `markScreen` in front (w220-19). */
  screen?: boolean;
  /** Android only (plan 44): adds `a11y_risk`, `overlay`, `ime_untrusted`, `synthetic_input` and `known_malware`; the iOS core ignores it. */
  deviceThreat?: DeviceThreatOptions;
  /** iOS only (w220-19, catalog 1.25.0): adds `native_hook_indicated` (`inline_trampoline`, `symbol_rebound`); opt-in, observe only, never a verdict. Android ignores it. */
  nativeHook?: boolean;
  /** Adds `app_virtualized` (Android); iOS answers it `unsupported`. */
  virtualized?: boolean;
}

/** The app's own package lists for the threat detectors; package names stay in the app, never in a `detail`. */
export interface DeviceThreatOptions {
  riskyAccessibilityPackages?: string[];
  knownInputMethodPackages?: string[];
}

export type ReattestationOutcome =
  | { outcome: 'completed'; result: Record<string, unknown> }
  | { outcome: 'notNow'; reason: string; retryAfterMs: number }
  | { outcome: 'refused'; code: string; status: number };

export interface SealedOptions {
  allowPlainFallback?: boolean;
  plainStringsKey?: string;
}

// #840 (w220-3a), `androidExtensions` of hybrid-bridge-v1: transaction signature and offline chain, on Android and (w221-4) iOS; the shapes are
// the ones the Flutter plugin sends (a map of strings for the summary, closed error codes `Transaction:<CASE>` / `Offline:<CASE>`).

/** The DICT key types of `pix_key_change` (contracts/api/operation-summary-v1.md); the SDK checks the format of `newKey` for the type. */
export type PixKeyType = 'CPF' | 'CNPJ' | 'PHONE' | 'EMAIL' | 'EVP';

/** The payment summary (`transaction-summary-v1`): has no `kind`. Fields are strings; the native SDK checks every format. */
export interface PaymentSummary {
  amount: string;
  currency: string;
  recipientName: string;
  recipientKey: string;
  recipientInstitution?: string;
}

/** `pix_key_change`: a summary without an amount (operation-summary-v1). The key is shown masked only for CPF and EVP, with a note. */
export interface PixKeyChangeSummary {
  kind: 'pix_key_change';
  keyType: PixKeyType;
  newKey: string;
  /** The holder of the NEW key, as the DICT answers (not the user's own profile). */
  holderName: string;
  holderInstitution?: string;
}

/** `operation_approval`: a generic approval without an amount (operation-summary-v1). `action` is a code, `^[a-z][a-z0-9_]{0,63}$`. */
export interface OperationApprovalSummary {
  kind: 'operation_approval';
  action: string;
  subject: string;
  reference?: string;
  counterpartyName?: string;
}

/** What the person sees and the signature covers. Anything else is `Transaction:INVALID_SUMMARY` and nothing is shown. */
export type DisplayedSummary = PaymentSummary | PixKeyChangeSummary | OperationApprovalSummary;

/** Captions of the confirmation screen; absent = the SDK's Portuguese ones. Every value must be a non-empty string. */
export interface ConfirmationTexts {
  title?: string; amount?: string; recipient?: string; key?: string; institution?: string; confirm?: string; cancel?: string;
  pixKeyTitle?: string; keyType?: string; newKey?: string; holder?: string; maskedKeyNote?: string;
  approvalTitle?: string; action?: string; subject?: string; reference?: string; counterparty?: string;
  /** Label by key type (`CPF`...); a label for an unknown type is ignored. */
  keyTypeLabels?: Partial<Record<PixKeyType, string>>;
  /** Label by `action` code. */
  actionLabels?: Record<string, string>;
}

/** What `txSign` and `txConfirmAndSign` share: the person must authenticate; `biometricOnly` absent = strong biometric only. */
export interface TransactionPromptOptions {
  operationId: string;
  /** The request body the signature covers; crosses the bridge as Base64. */
  body: Uint8Array;
  reason?: string;
  cancelLabel?: string;
  biometricOnly?: boolean;
}

export interface ConfirmAndSignOptions extends TransactionPromptOptions {
  summary: DisplayedSummary;
  texts?: ConfirmationTexts;
}

export interface TransactionKeyCreateOptions {
  /** Android attests the key against it; iOS ignores it (`txKeyCreate` then replies the key's SPKI DER, not the Android body). */
  challenge: EnrollmentChallenge;
  /** Absent = true. */
  biometricOnly?: boolean;
  /** Absent = false. Android only (iOS ignores it). */
  strongBox?: boolean;
}

/** One item of the offline chain, as `offlineSeal` replies and `offlineReconcileBody` takes it (binary fields base64url, no padding). */
export interface OfflineSeal {
  seq: number;
  bootCount: number;
  elapsedRealtimeNanos: number;
  wallClockMillis: number;
  operationDigest: string;
  prevHash: string;
  hash: string;
  signature: string;
}

export interface OfflineSealOptions {
  /** The text of the `201` of `offline-permits`, as received. */
  permit: string;
  /** SHA-256 of the operation, 32 bytes; crosses the bridge as Base64. */
  operationDigest: Uint8Array;
}

export interface OfflineReconcileOptions {
  permit: string;
  seals: OfflineSeal[];
}

/** An error of the SDK or of the bridge, with the stable `code` of hybrid-bridge-v1 (rejected promise `code`). */
export class SentomaruError extends Error {
  readonly code: string;
  constructor(code: string, message?: string) {
    super(message ?? code);
    this.name = 'SentomaruError';
    this.code = code;
  }
}

/** The one native entry point (Kotlin `SentomaruPlugin.call`, through src/native.ts). */
export interface NativeSentomaru {
  call(method: string, args: Record<string, unknown>): Promise<unknown>;
}

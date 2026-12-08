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
  /** Adds `screen_capture` and `screen_shared`; on iOS `screen_capture` is UNSUPPORTED. */
  screen?: boolean;
  /** Android only (plan 44): adds `a11y_risk`, `overlay`, `ime_untrusted`, `synthetic_input` and `known_malware`; the iOS core ignores it. */
  deviceThreat?: DeviceThreatOptions;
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

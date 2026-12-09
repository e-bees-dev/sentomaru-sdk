// Types of @ebees/sentomaru-web/presence, issue #626. Checked by `npm run check:types` (tsc --strict).
import type { SignableBody } from './sentomaru-web-signer.js';

export interface PresenceScope {
  organization: string;
  app: string;
  environment: string;
}

/** What the page shows and executes: the inputs of the transactional challenge (contracts/web/web-presence-v1.md section 2). */
export interface PresenceBinding {
  /** `<org>/<app>/<env>` or its parts. */
  scope: string | PresenceScope;
  /** [A-Za-z0-9._:-]{1,128} */
  subjectRef: string;
  /** [a-z0-9._-]{1,64} */
  operation: string;
  /** [A-Za-z0-9._:-]{1,128} */
  operationId: string;
  /** 16 bytes, canonical base64url (the server's `nonce`). */
  nonce: string;
  /** The exact bytes executed; digested here unless `payloadDigest` is given. */
  payload?: SignableBody;
  /** SHA-256, canonical base64url. */
  payloadDigest?: string;
}

export declare function buildTransactionalPresenceChallenge(input: PresenceBinding & { subtle?: SubtleCrypto }): Promise<{
  payloadDigestBase64Url: string;
  challengeBytes: Uint8Array;
  challengeBase64Url: string;
}>;

export type StepUpMethod = 'webauthn' | 'turnstile' | 'pow';
export type StepUpResolver = (context: Record<string, unknown>) => Promise<string | null | undefined> | string | null | undefined;

export declare function createStepUpOrchestrator(handlers?: {
  resolveWebAuthn?: StepUpResolver;
  resolveTurnstile?: StepUpResolver;
  resolvePow?: StepUpResolver;
}): (context?: Record<string, unknown>) => Promise<{ resolved: true; method: StepUpMethod; token: string } | { resolved: false; method: null; token: null }>;

export interface BrowserCapabilities {
  webCryptoP256: boolean;
  indexedDb: boolean;
  webAuthn: boolean;
  /** Always null: DBSC has no script-visible API, so a page cannot know. Only the server sees a registration arrive. */
  dbscHeaderSupported: null;
  tier: 'full-bound' | 'signer-only' | 'fallback-only';
}

export declare function probeBrowserCapabilities(env?: unknown): BrowserCapabilities;

export interface PresenceSupport {
  webAuthn: boolean;
  /** null: the browser did not answer. */
  userVerifyingPlatformAuthenticator: boolean | null;
  clientCapabilities: Record<string, boolean> | null;
}

export declare function probePresenceSupport(env?: unknown): Promise<PresenceSupport>;

export type PresenceErrorCode =
  | 'unsupported' | 'not-allowed' | 'security' | 'invalid-state' | 'aborted' | 'challenge-mismatch' | 'invalid-input' | 'malformed-response' | 'failed';

export declare const PRESENCE_ERROR_CODES: readonly PresenceErrorCode[];

export declare class SentomaruPresenceError extends Error {
  constructor(code: PresenceErrorCode, message: string, options?: { cause?: unknown });
  readonly code: PresenceErrorCode;
}

export type UserVerification = 'required' | 'preferred' | 'discouraged';

/** The subset of CredentialsContainer the ceremonies use (injectable for tests). */
export interface PresenceCredentials {
  create(options: { publicKey: unknown; signal?: AbortSignal }): Promise<unknown>;
  get(options: { publicKey: unknown; signal?: AbortSignal }): Promise<unknown>;
}

export interface CreatePresenceCredentialInput {
  /** The 32-byte registration challenge of POST …/web/presence-credentials/challenges, base64url. */
  challenge: string;
  /** Lower-case host name. */
  rpId: string;
  rpName: string;
  /** 1 to 64 opaque bytes made by the consumer's backend. */
  userHandle: Uint8Array | ArrayBuffer;
  /** Stays with the browser and the authenticator; never sent to Sentomaru. */
  userName: string;
  userDisplayName?: string;
  userVerification?: UserVerification;
  excludeCredentialIds?: readonly string[];
  timeout?: number;
  signal?: AbortSignal;
  credentials?: PresenceCredentials;
  PublicKeyCredentialImpl?: unknown;
}

/** Add `subjectRef` and the backend's own `origins`, then POST …/web/presence-credentials. */
export interface PresenceCredentialMembers {
  rpId: string;
  credentialId: string;
  clientDataJson: string;
  attestationObject: string;
}

export declare function createPresenceCredential(input: CreatePresenceCredentialInput): Promise<PresenceCredentialMembers>;

export interface GetPresenceAssertionInput {
  /** The `challenge` of POST …/web/presence-challenges, base64url. */
  challenge: string;
  rpId: string;
  allowCredentialIds?: readonly string[];
  userVerification?: UserVerification;
  /** When given, a challenge not bound to it throws `challenge-mismatch` before any prompt. */
  binding?: PresenceBinding;
  timeout?: number;
  signal?: AbortSignal;
  credentials?: PresenceCredentials;
  PublicKeyCredentialImpl?: unknown;
  subtle?: SubtleCrypto;
}

/** The `presence` member of the v2 evaluation, without `origins` (the backend declares them). Never a `userHandle`. */
export interface PresenceAssertionMembers {
  credentialId: string;
  clientDataJson: string;
  authenticatorData: string;
  signature: string;
  /** Present only when `binding` was given. */
  subjectRef?: string;
  operationId?: string;
  payloadDigest?: string;
  nonce?: string;
}

export declare function getPresenceAssertion(input: GetPresenceAssertionInput): Promise<PresenceAssertionMembers>;

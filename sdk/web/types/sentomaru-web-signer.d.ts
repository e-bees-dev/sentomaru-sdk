// Types of @ebees/sentomaru-web (entry "."), issue #621. Hand-written next to sentomaru-web-signer.mjs and checked by `npm run check:types` (tsc --strict).

/** Largest body a signed request may carry (32 KiB): what SentomaruWebSession.ProofFrom and the web/session-proofs route forward. */
export declare const MAX_SIGNED_BODY_BYTES: 32768;

export type SentomaruSigningErrorCode = 'unsignable-body' | 'body-too-large' | 'no-proof-material' | 'signing-failed';

/** A body or request this package will not sign. A TypeError, as in 1.0.0. */
export declare class SentomaruSigningError extends TypeError {
  constructor(code: SentomaruSigningErrorCode, message: string);
  readonly code: SentomaruSigningErrorCode;
}

/** Bodies with one byte form. FormData and streams are refused (SentomaruSigningError `unsignable-body`). */
export type SignableBody = string | Uint8Array | ArrayBuffer | ArrayBufferView | URLSearchParams | Blob | null | undefined;

export declare function normalizeBodyBytes(body: SignableBody): Promise<Uint8Array>;

export interface FileManifest {
  name: string;
  type: string;
  size: number;
  /** SHA-256 of the file, base64. */
  sha256: string;
}

export declare function fileManifest(file: Blob, subtle?: SubtleCrypto): Promise<FileManifest>;

export declare function generateSessionKey(subtle?: SubtleCrypto): Promise<CryptoKeyPair>;

/** SubjectPublicKeyInfo (DER), base64. */
export declare function exportPublicKey(keyPair: CryptoKeyPair, subtle?: SubtleCrypto): Promise<string>;

export interface SignatureHeaders {
  'Content-Digest': string;
  'Signature-Input': string;
  Signature: string;
}

export interface SignRequestInput {
  keyPair: CryptoKeyPair;
  /** [A-Za-z0-9_.:-]{1,128} */
  keyId: string;
  /** The server's single-use nonce, [A-Za-z0-9_.:-]{1,128}. */
  nonce: string;
  method: string;
  /** Absolute URL. */
  url: string;
  body?: SignableBody;
  /** Seconds since the epoch. */
  created?: number;
  subtle?: SubtleCrypto;
}

export declare function signRequest(input: SignRequestInput): Promise<SignatureHeaders>;

export type MessageLocale = 'pt-BR' | 'en' | 'es';
export type BlockedSituation = 'attestation_failed' | 'verification_denied' | 'challenge' | 'defer' | 'unavailable' | 'enrollment_pending';

export declare const BLOCKED_MESSAGE_KEY: 'critical_operations_blocked';
export declare const DEFAULT_MESSAGES: Readonly<Record<MessageLocale, string>>;
export declare const SITUATIONS: readonly BlockedSituation[];

export declare function resolveLocale(tag: string | null | undefined): MessageLocale;

export declare function userMessage(situation: string, options?: { locale?: string; overrides?: Partial<Record<MessageLocale, string>> }): string | null;

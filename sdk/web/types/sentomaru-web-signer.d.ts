// Types of @ebees/sentomaru-web (entry "."), issue #621. Hand-written next to sentomaru-web-signer.mjs and checked by `npm run check:types` (tsc --strict).

/** Largest body a signed request may carry (32 KiB): what SentomaruWebSession.ProofFrom and the web/session-proofs route forward. */
export declare const MAX_SIGNED_BODY_BYTES: 32768;

export type SentomaruSigningErrorCode = 'unsignable-body' | 'body-too-large' | 'no-proof-material' | 'signing-failed';

/** A body or request this package will not sign. A TypeError, as in 1.0.0. */
export declare class SentomaruSigningError extends TypeError {
  constructor(code: SentomaruSigningErrorCode, message: string);
  readonly code: SentomaruSigningErrorCode;
}

/** Bodies with one byte form. FormData is refused here (use encodeFormData / signFormData), as are streams (SentomaruSigningError `unsignable-body`). */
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

export interface EncodedFormData {
  /** The multipart bytes the browser sends, boundary included. Send exactly these. */
  bytes: Uint8Array;
  /** `multipart/form-data; boundary=...` of those bytes. */
  contentType: string;
}

/** 1.1.0: serializes a FormData once (through a Request) and returns its bytes and Content-Type. Refused over 32 KiB (`body-too-large`). */
export declare function encodeFormData(formData: FormData, RequestImpl?: typeof Request): Promise<EncodedFormData>;

export interface SignedBody {
  /** Send as the request body, unchanged. */
  body: Uint8Array;
  contentType: string;
  /** Content-Digest, Signature-Input, Signature and Content-Type: set all of them on the request. */
  headers: SignatureHeaders & { 'Content-Type': string };
}

export type SignBodyInput = Omit<SignRequestInput, 'body' | 'method'> & { method?: string };

/** 1.1.0: signs a FormData over its already built multipart bytes. `method` defaults to POST. */
export declare function signFormData(input: SignBodyInput & { formData: FormData; RequestImpl?: typeof Request }): Promise<SignedBody>;

/** 1.1.0: signs a Blob/File upload (up to 32 KiB) over its bytes. `method` defaults to PUT. */
export declare function signUpload(input: SignBodyInput & { file: Blob }): Promise<SignedBody>;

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

// Types of @ebees/sentomaru-web/session, issue #621. Checked by `npm run check:types` (tsc --strict).
import type { SignatureHeaders } from './sentomaru-web-signer.js';

export declare const DEFAULT_DATABASE: 'sentomaru-web';
export declare const STORE: 'session-keys';

export interface KeyStore {
  get(name: string): Promise<unknown>;
  put(name: string, value: unknown): Promise<void>;
  delete(name: string): Promise<void>;
}

export declare function indexedDbKeyStore(options?: { indexedDB?: IDBFactory; database?: string }): KeyStore;

export declare function isNonExtractableP256(pair: unknown): pair is CryptoKeyPair;

export declare function keyIdFor(publicKeyBase64: string, subtle?: SubtleCrypto): Promise<string>;

export interface SessionKey {
  keyPair: CryptoKeyPair;
  /** SPKI, base64: what the backend registers. */
  publicKey: string;
  keyId: string;
  /** True when a new pair was generated and stored. */
  created: boolean;
}

export declare function loadOrCreateSessionKey(options: {
  store: KeyStore;
  name?: string;
  generate?: (subtle: SubtleCrypto) => Promise<CryptoKeyPair>;
  subtle?: SubtleCrypto;
}): Promise<SessionKey>;

export declare function forgetSessionKey(options: { store: KeyStore; name?: string }): Promise<void>;

export interface SignedRouteRule {
  /** HTTP method (case-insensitive) or '*'. */
  method: string;
  /** Exact path, a prefix ending in '*', or a RegExp tested against the path. */
  path: string | RegExp;
}

export declare function matchSignedRoute(rules: readonly SignedRouteRule[], request: { method: string; url: string; origin?: string }): boolean;

export interface BodyForSigning {
  bytes: Uint8Array;
  /** The value to send: exactly the bytes that were signed. */
  send: string | Uint8Array | ArrayBuffer | null;
  contentType: 'application/json' | 'application/x-www-form-urlencoded;charset=UTF-8' | null;
}

/** Throws SentomaruSigningError for FormData, Blob, streams and bodies over 32 KiB. */
export declare function bodyForSigning(body: string | Uint8Array | ArrayBuffer | ArrayBufferView | URLSearchParams | Record<string, unknown> | unknown[] | null | undefined): BodyForSigning;

export interface RequestSigner {
  sign(request: { method: string; url: string; body?: Parameters<typeof bodyForSigning>[0] }): Promise<{ headers: SignatureHeaders } & Pick<BodyForSigning, 'send' | 'contentType'>>;
}

export declare function createRequestSigner(options: {
  keyPair: CryptoKeyPair;
  keyId: string;
  fetchNonce: () => Promise<string>;
  now?: () => number;
  subtle?: SubtleCrypto;
}): RequestSigner;

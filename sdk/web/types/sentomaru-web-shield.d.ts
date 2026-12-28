// Types of @ebees/sentomaru-web/shield, w241. Checked by `npm run check:types` (tsc --strict). The Angular and axios shapes are structural: the package imports neither.
import type { KeyStore } from './sentomaru-web-session.js';
import type { ObservedDomViolation } from './sentomaru-dom-guard.js';

export { SentomaruSigningError } from './sentomaru-web-signer.js';
export { SentomaruPresenceError } from './sentomaru-web-presence.js';

export type ShieldEventCode =
  | 'signing-failed' | 'sent-unsigned'
  /** A protected request was answered with a redirect, which is not followed. */
  | 'redirect-refused'
  /** The backend accepts a key only near a login: ask the person to sign in again. */
  | 'session-key-login-required'
  /** The registration after an accepted login failed; the next signed request tries again. */
  | 'session-key-not-registered'
  | 'login-challenge-started' | 'login-challenge-solved' | 'login-challenge-failed' | 'login-throttled' | 'worker-unavailable'
  | 'step-up-started' | 'step-up-completed' | 'step-up-cancelled' | 'step-up-failed' | 'step-up-unavailable' | 'passkey-missing'
  | 'dom-guard-report-failed';

export interface ShieldEvent {
  type: 'info' | 'error';
  code: ShieldEventCode;
  /** The text of `messages` for this code, or the code itself. */
  message: string;
  /** The configured route (`POST /api/login`), never the address of the request. */
  route?: string;
  /** A closed code, for support and tests. Not for the person. */
  reason?: string;
  /** On `login-throttled`. */
  retryAfterSeconds?: number;
  /** On `login-challenge-started`. */
  kind?: 'work' | 'external';
  /** On `login-challenge-started`: gives up, and the page gets the server's 403. */
  cancel?: () => void;
}

export type ShieldMessages = Record<ShieldEventCode, string>;
export declare const ptBR: ShieldMessages;
export declare const en: ShieldMessages;
export declare const es: ShieldMessages;

export declare class SentomaruShieldError extends Error {
  constructor(code: string, status?: number, detail?: string);
  /** `config-invalid` when the shield is created wrongly; `redirect-refused`; or the code of the backend. */
  readonly code: string;
  /** 0 when there was no HTTP answer. */
  readonly status: number;
}

export interface ShieldRoute {
  /** HTTP method (case-insensitive) or '*'. */
  method: string;
  /** Exact path, a prefix ending in '*', or a RegExp tested against the path. */
  path: string | RegExp;
}

export interface SignedShieldRoute extends ShieldRoute {
  /** false sends the request without the proof when signing is not possible, after the event `sent-unsigned`. Default: the value of `signing`. */
  failClosed?: boolean;
  /** Limit for the whole signature (key, registration, nonce). Default: the value of `signing`. */
  timeoutMs?: number;
}

/** A protection. `Api` is what it adds to the shield. */
export interface ShieldFeature<Api = unknown> {
  readonly name: string;
  /** Internal: called by createSentomaruShield. */
  install(context: any): { api?: Api };
}

export interface SessionApi {
  session: {
    /** Registers the key for the session, always again. Call it after a login that did not go through a `loginChallenge` route of this shield. */
    start(): Promise<void>;
    /** At the logout: cleans only what this page holds, and never calls the backend, which deletes the key when it ends the session. `forgetKey` deletes the local key too. */
    end(options?: { forgetKey?: boolean }): Promise<void>;
  };
}

export declare function signing(options: {
  routes: readonly SignedShieldRoute[];
  /** Default true: a request that cannot be signed is not sent. */
  failClosed?: boolean;
  /** Default 10000. */
  timeoutMs?: number;
  /** IndexedDB database name. */
  database?: string;
  store?: KeyStore;
  subtle?: SubtleCrypto;
}): ShieldFeature<SessionApi>;

export type ExternalChallengeSolver = (challenge: { siteKey?: string; signal: AbortSignal }) => Promise<string | null | undefined> | string | null | undefined;

export declare function loginChallenge(options: {
  routes: readonly (ShieldRoute & { timeoutMs?: number })[];
  /** By provider name, as the backend sends it. */
  external?: Record<string, ExternalChallengeSolver>;
  /** Address of sentomaru-web-work-worker.mjs, on the page's origin. */
  worker?: string;
  /** Default 60000, and never more than the life of the challenge. */
  timeoutMs?: number;
}): ShieldFeature;

export type PresenceReview = (request: { operation: string; text: string; signal: AbortSignal }) => boolean | Promise<boolean>;

/** The `presence` member the backend forwards. */
export interface ApprovedPresence {
  operationId: string;
  nonce: string;
  credentialId: string;
  clientDataJson: string;
  authenticatorData: string;
  signature: string;
}

export interface PresenceApi {
  presence: {
    approve(request: { operation: string; input?: unknown; review?: PresenceReview; signal?: AbortSignal }): Promise<{ presence: ApprovedPresence; text: string }>;
    status(options?: { signal?: AbortSignal }): Promise<{ registered: number }>;
    /** Call it only from an explicit act of the person. `replace`: the old ones stop being accepted only after the backend accepted the new one. */
    register(options?: { replace?: boolean; signal?: AbortSignal }): Promise<{ outcome: string }>;
  };
}

export declare function stepUp(options?: {
  /** Default: the routes of `signing`. */
  routes?: readonly ShieldRoute[];
  /** Shows the server's text before the passkey prompt. Only `true` goes on. */
  review?: PresenceReview;
  /** Asked only when this browser or this account has no passkey. Resolve to true after YOUR backend verified the factor for this id. */
  otherFactor?: (request: { id: string; operation?: string; signal: AbortSignal }) => Promise<boolean>;
  /**
   * Asked only by `presence.register()`, for the first passkey of an account: the backend always wants the person to prove who they are then. Your backend counts the wrong attempts, as in the login. Resolve to the text that YOUR backend's hook checks
   * (a password, a code, a single-use token; up to 1024 characters), or to null when the person gives up. The shield puts it in the body of that call and nowhere else.
   */
  reauthenticate?: (request: { signal: AbortSignal }) => Promise<string | null>;
  /** Default 120000, for each act of the person. */
  timeoutMs?: number;
}): ShieldFeature<PresenceApi>;

export declare function automationHint(): ShieldFeature;

export interface DomGuardApi {
  domGuard: { readonly violations: readonly ObservedDomViolation[]; flush(): Promise<void> };
}

export declare function domGuard(options?: {
  allowedOrigins?: readonly string[];
  /** Default true. */
  allowInlineScripts?: boolean;
  /** Default true. */
  watchNetwork?: boolean;
  delayMs?: number;
}): ShieldFeature<DomGuardApi>;

interface AngularRequest {
  readonly method: string;
  readonly url: string;
  readonly urlWithParams?: string;
  readonly body: unknown;
  serializeBody?(): unknown;
  clone(update: { setHeaders?: Record<string, string>; body?: any }): any;
}

export interface Shield {
  fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response>;
  /** Assignable to Angular's HttpInterceptorFn. `Observable` is the class of 'rxjs'. */
  angular(observable: new (subscribe: (subscriber: any) => any) => unknown): <Req extends AngularRequest, Out>(req: Req, next: (req: Req) => Out) => Out;
  /** axios 1.x: `shield.axios(instance, axios.getAdapter)`. Returns the instance. */
  axios<T extends { defaults: { adapter?: any }; getUri(config?: any): string }>(instance: T, getAdapter?: (adapters: any) => any): T;
  stop(): void;
}

type ApiOf<F> = F extends ShieldFeature<infer Api> ? (unknown extends Api ? {} : Api) : {};
type Union<T> = (T extends unknown ? (value: T) => void : never) extends (value: infer All) => void ? All : never;

export type ShieldHeaders = Headers | Record<string, string | null | undefined> | null | undefined;

/** Throws a {@link SentomaruShieldError} `config-invalid` when the configuration is wrong. */
export declare function createSentomaruShield<const Features extends readonly ShieldFeature<any>[] = []>(options: {
  /** An http or https origin, without a path. Default: the page's origin. Only requests to it are touched. Required where there is no page (server rendering). */
  apiOrigin?: string;
  /** Where the backend maps the shield's routes. Default `/api/sentomaru`. */
  basePath?: string;
  use: Features;
  /** Without it, errors go to console.warn. */
  onEvent?: (event: ShieldEvent) => void;
  messages?: Partial<ShieldMessages>;
  /**
   * Headers for the shield's OWN calls (session, step-up, presence, report), asked before each one: `() => ({ Authorization: `Bearer ${token()}` })`. They go only to
   * `apiOrigin`, and appear in no event or error. Your own requests are not touched. A failure here makes the call fail with `headers-failed`.
   */
  headers?: (call: { method: string; path: string }) => ShieldHeaders | Promise<ShieldHeaders>;
  /** Replaces fetch for the shield's own calls and for `shield.fetch`. */
  fetchImpl?: typeof fetch;
}): Shield & Union<ApiOf<Features[number]>>;

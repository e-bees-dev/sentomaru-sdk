// Types of @ebees/sentomaru-web/adapters, issue #621. Checked by `npm run check:types` (tsc --strict). The Angular types are structural, so the package
// imports neither @angular/common nor rxjs; an Angular app passes its own HttpRequest/HttpHandlerFn and `from`/`switchMap` and gets an HttpInterceptorFn.

export { MAX_SIGNED_BODY_BYTES } from './sentomaru-web-signer.js';

export declare const STEP_UP_ERROR_CODE: 'challenge-required';
export declare const STEP_UP_KIND: 'step_up';

export interface ProofMaterial {
  keyPair: CryptoKeyPair;
  keyId: string;
  nonce: string;
  created?: number;
}

export type GetProofMaterial = (request: { method: string; url: string }) => Promise<ProofMaterial | null | undefined>;

export type OnUnsigned = (reason: string, request: { method: string; url: string }) => void | Promise<void>;

/** `failClosed` (default true) rejects instead of sending unsigned; turning it off requires `onUnsigned`. */
export type FailurePolicy = { failClosed?: true; onUnsigned?: OnUnsigned } | { failClosed: false; onUnsigned: OnUnsigned };

export type RouteMatch = RegExp | ((method: string, url: string) => boolean);

export declare function isStepUpResponse(response: Response): Promise<boolean>;

export type SentomaruFetchOptions = {
  getProofMaterial: GetProofMaterial;
  fetchImpl?: (request: Request) => Promise<Response>;
  RequestImpl?: typeof Request;
  baseOrigin?: string;
  match?: RouteMatch;
  /** Return false to skip the retry. */
  onStepUp?: (response: Response) => unknown;
  retryAfterStepUp?: boolean;
  subtle?: SubtleCrypto;
} & FailurePolicy;

export declare function createSentomaruFetch(options: SentomaruFetchOptions): (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

/** 1.1.0: `(url, formDataOrFile, init?) => Response`; a FormData is POSTed and a Blob/File PUT, both signed over the bytes sent. */
export declare function createSentomaruUpload(options: SentomaruFetchOptions): (url: RequestInfo | URL, body: FormData | Blob, init?: RequestInit) => Promise<Response>;

/** The parts of Angular's HttpRequest the interceptor uses. */
export interface AngularRequestLike {
  readonly method: string;
  readonly url: string;
  readonly urlWithParams?: string;
  readonly body: unknown;
  serializeBody?(): unknown;
  clone(update: { setHeaders: Record<string, string> }): this;
}

/**
 * `{ from, switchMap }` from 'rxjs'. Typed loosely on purpose: RxJS's own generic signatures must be assignable here, and the package does not import rxjs. The
 * interceptor's return type comes from `next` (Angular's HttpHandlerFn), so the app still gets `Observable<HttpEvent<unknown>>`.
 */
export interface RxFunctions {
  from: (input: Promise<any>) => any;
  switchMap: (project: (value: any) => any) => any;
}

export type AngularInterceptorOptions = {
  getProofMaterial: GetProofMaterial;
  rx: RxFunctions;
  baseOrigin?: string;
  match?: RouteMatch;
  subtle?: SubtleCrypto;
} & FailurePolicy;

/** Assignable to Angular's `HttpInterceptorFn`: `(req: HttpRequest<unknown>, next: HttpHandlerFn) => Observable<HttpEvent<unknown>>`. */
export declare function createAngularInterceptor(options: AngularInterceptorOptions): <Req extends AngularRequestLike, Out>(req: Req, next: (req: Req) => Out) => Out;

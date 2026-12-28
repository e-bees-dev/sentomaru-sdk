// #621 type check only (not shipped): the declarations of Angular 17+ `@angular/common/http` and RxJS 7 that the consumer file needs, copied in their
// public shape so `tsc --strict` checks that createAngularInterceptor is assignable to a real-looking HttpInterceptorFn WITHOUT installing either package
// (no dependency without the owner's yes). A check against the real packages is still to be done (sdk/web/README.md, "Not done here").

declare module 'rxjs' {
  export interface Subscription { unsubscribe(): void; readonly closed: boolean }
  export interface Observer<T> { next: (value: T) => void; error: (err: unknown) => void; complete: () => void }
  export interface OperatorFunction<T, R> { (source: Observable<T>): Observable<R> }
  export class Observable<T> {
    constructor(subscribe?: (subscriber: Observer<T>) => (() => void) | void);
    subscribe(observer?: Partial<Observer<T>> | ((value: T) => void)): Subscription;
    pipe(): Observable<T>;
    pipe<A>(op1: OperatorFunction<T, A>): Observable<A>;
    pipe<A, B>(op1: OperatorFunction<T, A>, op2: OperatorFunction<A, B>): Observable<B>;
    pipe<A, B, C>(op1: OperatorFunction<T, A>, op2: OperatorFunction<A, B>, op3: OperatorFunction<B, C>): Observable<C>;
  }
  export type ObservableInput<T> = Observable<T> | PromiseLike<T> | ArrayLike<T> | Iterable<T>;
  export type ObservedValueOf<O> = O extends ObservableInput<infer T> ? T : never;
  export function from<O extends ObservableInput<any>>(input: O): Observable<ObservedValueOf<O>>;
  export function switchMap<T, O extends ObservableInput<any>>(project: (value: T, index: number) => O): OperatorFunction<T, ObservedValueOf<O>>;
}

declare module '@angular/common/http' {
  import type { Observable } from 'rxjs';
  export class HttpHeaders { get(name: string): string | null }
  export class HttpRequest<T> {
    readonly body: T | null;
    readonly headers: HttpHeaders;
    readonly method: string;
    readonly url: string;
    readonly urlWithParams: string;
    serializeBody(): ArrayBuffer | Blob | FormData | URLSearchParams | string | null;
    clone(): HttpRequest<T>;
    clone(update: { headers?: HttpHeaders; body?: T | null; method?: string; url?: string; setHeaders?: { [name: string]: string | string[] } }): HttpRequest<T>;
    clone<V>(update: { headers?: HttpHeaders; body?: V | null; method?: string; url?: string; setHeaders?: { [name: string]: string | string[] } }): HttpRequest<V>;
  }
  export type HttpEvent<T> = { type: number; body?: T | null };
  export type HttpHandlerFn = (req: HttpRequest<unknown>) => Observable<HttpEvent<unknown>>;
  export type HttpInterceptorFn = (req: HttpRequest<unknown>, next: HttpHandlerFn) => Observable<HttpEvent<unknown>>;
}

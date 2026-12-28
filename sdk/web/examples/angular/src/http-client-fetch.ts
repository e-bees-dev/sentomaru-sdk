import { HttpClient, HttpErrorResponse } from '@angular/common/http';
import { catchError, firstValueFrom, of } from 'rxjs';

let http: HttpClient;
/** Call it at the start of the application: the shield is created before the injector. */
export const connectHttpClient = (client: HttpClient) => { http = client; };

/** `fetchImpl` over HttpClient: the shield's own calls go through YOUR interceptors. */
export const httpClientFetch: typeof fetch = async (input, init) => {
  const request = new Request(input, init);
  const { status, headers, body } = await firstValueFrom(http.request(request.method, request.url, {
    body: (await request.text()) || null, headers: Object.fromEntries(request.headers), observe: 'response', responseType: 'text',
    withCredentials: request.credentials === 'include',
  }).pipe(catchError((e: HttpErrorResponse) => of({ status: e.status, headers: e.headers, body: e.error as string }))));
  if (status === 0) throw new TypeError('network');
  return new Response(status === 204 ? null : body, { status, headers: { 'Content-Type': headers.get('Content-Type') ?? 'text/plain' } });
};

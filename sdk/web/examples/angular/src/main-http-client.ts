// The second way of examples/README.md: the application authenticates with a header that its own interceptor adds.
// angular.json replaces shield.ts with shield-http-client.ts in this configuration.
import { HttpClient, HttpInterceptorFn, provideHttpClient, withInterceptors } from '@angular/common/http';
import { bootstrapApplication } from '@angular/platform-browser';
import { App } from './app';
import { connectHttpClient } from './http-client-fetch';
import { shieldInterceptor } from './shield';

const tenant: HttpInterceptorFn = (req, next) => next(req.clone({ setHeaders: { Authorization: 'Bearer example-token' } }));

bootstrapApplication(App, { providers: [provideHttpClient(withInterceptors([tenant, shieldInterceptor]))] })
  .then(app => connectHttpClient(app.injector.get(HttpClient)))
  .catch(error => console.error(error));

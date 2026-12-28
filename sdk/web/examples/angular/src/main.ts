import { provideHttpClient, withInterceptors } from '@angular/common/http';
import { bootstrapApplication } from '@angular/platform-browser';
import { App } from './app';
import { shieldInterceptor } from './shield';

bootstrapApplication(App, { providers: [provideHttpClient(withInterceptors([shieldInterceptor]))] }).catch(error => console.error(error));

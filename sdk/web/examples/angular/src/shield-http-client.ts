import { signal } from '@angular/core';
import { Observable } from 'rxjs';
import { createSentomaruShield, signing, loginChallenge, stepUp, automationHint, ptBR } from '@ebees/sentomaru-web/shield';
import { httpClientFetch } from './http-client-fetch';

export const notice = signal('');

export const shield = createSentomaruShield({
  use: [
    signing({ routes: [{ method: 'POST', path: '/api/pay' }] }),
    loginChallenge({ routes: [{ method: 'POST', path: '/api/login' }] }),
    stepUp({ reauthenticate: async () => document.querySelector<HTMLInputElement>('#password')?.value || null }), // yours: a dialog of its own
    automationHint(),
  ],
  messages: ptBR,
  onEvent: event => notice.set(event.message),
  fetchImpl: httpClientFetch,
});

export const shieldInterceptor = shield.angular(Observable);

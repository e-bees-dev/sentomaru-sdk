// w241: the types of ./shield as an application uses them. Real rxjs types when present are not needed: framework-shapes.d.ts has the shapes.
import { createSentomaruShield, signing, loginChallenge, stepUp, automationHint, domGuard, ptBR, SentomaruShieldError } from '@ebees/sentomaru-web/shield';
import type { ShieldEvent } from '@ebees/sentomaru-web/shield';
import type { HttpInterceptorFn } from '@angular/common/http';
import { Observable } from 'rxjs';

const shield = createSentomaruShield({
  apiOrigin: 'https://shop.example.test',
  use: [
    signing({ routes: [{ method: 'POST', path: '/api/pay' }, { method: 'POST', path: '/api/pix-key', failClosed: false, timeoutMs: 1500 }] }),
    loginChallenge({ routes: [{ method: 'POST', path: '/api/login' }], external: { turnstile: async ({ siteKey, signal }) => (signal.aborted ? null : siteKey) } }),
    stepUp({ review: ({ text }) => text.length > 0, reauthenticate: async ({ signal }) => (signal.aborted ? null : 'code') }),
    automationHint(),
  ],
  headers: async ({ path }) => ({ Authorization: `Bearer ${path}`, 'X-Tenant': undefined }),
  messages: { ...ptBR, 'login-throttled': 'Espere.' },
  onEvent: (event: ShieldEvent) => { if (event.code === 'login-challenge-started') event.cancel?.(); },
});

export const interceptor: HttpInterceptorFn = shield.angular(Observable);

export async function use(): Promise<void> {
  const response: Response = await shield.fetch('/api/pay', { method: 'POST' });
  await shield.session.start();
  const { presence, text } = await shield.presence.approve({ operation: 'checkout', input: { method: 'pix' } });
  void [response.ok, presence.operationId, text.length];
  // @ts-expect-error domGuard was not imported into `use`.
  void shield.domGuard;
  const guarded = createSentomaruShield({ use: [domGuard()] });
  await guarded.domGuard.flush();
  // @ts-expect-error signing was not imported into `use`.
  void guarded.session;
  // @ts-expect-error an unknown event code has no text.
  createSentomaruShield({ use: [], messages: { nope: 'x' } });
  if (new SentomaruShieldError('network').status === 0) shield.stop();
}

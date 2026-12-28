import { createSentomaruShield, signing, loginChallenge, stepUp, automationHint, ptBR } from '@ebees/sentomaru-web/shield';

export const shield = createSentomaruShield({
  use: [
    signing({ routes: [{ method: 'POST', path: '/api/pay' }] }),
    loginChallenge({ routes: [{ method: 'POST', path: '/api/login' }], worker: '/sdk/sentomaru-web-work-worker.mjs' }),
    stepUp({ reauthenticate: async () => document.querySelector('#password').value || null }), // yours: a dialog of its own, never a value kept by the page
    automationHint(),
  ],
  messages: ptBR,
  onEvent: event => { document.querySelector('#notice').textContent = event.message; (window.events ??= []).push(event.code); },
});

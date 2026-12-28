import { shield } from './shield.mjs';

const post = (path, body) => shield.fetch(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
const on = (id, action) => document.querySelector(id).addEventListener('click', async () => {
  const result = document.querySelector('#result');
  result.textContent = '...';
  result.textContent = await action().then(String, error => error.name);
});

on('#login', async () => (await post('/api/login', { user: 'ana', password: document.querySelector('#password').value })).status);
on('#passkey', async () => (await shield.presence.register()).outcome);
on('#pay', async () => (await post('/api/pay', { total: 100 })).status);

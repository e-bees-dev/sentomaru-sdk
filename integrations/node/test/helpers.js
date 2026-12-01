import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { normalizeConfig } from '../src/config.js';

const here = path.dirname(fileURLToPath(import.meta.url));
export const repoRoot = path.resolve(here, '../../..');
export const SERVER_ADAPTER_VECTORS = path.join(repoRoot, 'contracts/sdk/server-adapter-vectors-v1.json');
export const SDK_VECTORS = path.join(repoRoot, 'verification/sdk/vectors/sdk-vectors-v1.json');

export const readJson = (file) => JSON.parse(readFileSync(file, 'utf8'));

/** Logger que guarda tudo: os testes afirmam o que foi e o que NUNCA foi registrado. */
export function recordingLogger() {
  const lines = [];
  const push = (level) => (...args) => lines.push(`${level}: ${args.join(' ')}`);
  return { lines, info: push('info'), warn: push('warn'), error: push('error') };
}

export function neutralRequest({ method = 'POST', url = '/api/ops', proof = 'both', bodyBytes = 1, headers = [], host, ...rest } = {}) {
  const raw = [];
  if (host) raw.push('Host', host);
  if (proof === 'both' || proof === 'input') raw.push('Signature-Input', 'sig1=("@method");created=1');
  if (proof === 'both' || proof === 'signature') raw.push('Signature', 'sig1=:AAAA:');
  if (proof === 'blank') raw.push('Signature-Input', ' ', 'Signature', '');
  raw.push('Content-Type', 'application/json', 'Authorization', 'Bearer user-secret-token', 'Cookie', 'session=secret');
  for (const [name, value] of headers) raw.push(name, value);
  return { method, url, rawHeaders: raw, body: Buffer.alloc(bodyBytes, 0x78), ...rest };
}

export { normalizeConfig };

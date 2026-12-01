// Configuração do laboratório (docs/sdk/lab-eventos-especificacao-2026-11-18.md, seção 4). Os valores NÃO ficam no
// repositório: vêm de `lab-config.json` (ignorado pelo Git), que o app lê pelo módulo nativo (asset do build ou arquivo
// no aparelho). O repositório traz só `lab-config.example.json`.
import type { InitializeOptions } from '../../src/types.ts';

/** Recusa do laboratório (ambiente que não é hml, campo ausente, URL fora do host). Nunca repete o valor recebido. */
export class LabRefusal extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'LabRefusal';
  }
}

export interface LabConfig {
  organization: string;
  app: string;
  environment: string;
  enrollmentUrl: string;
  allowedHost: string;
  challengeUrl: string;
  labBase: string;
  demoUser: string;
  operation: string;
  signedUrl: string;
  /** Digest SHA-256 do certificado de assinatura do app (hex, 64 a 95 caracteres, `:` aceito). Opcional. */
  expectedSignerDigest?: string;
}

export const REQUIRED_ENVIRONMENT = 'hml';
export const FIELD_NAMES = [
  'organization', 'app', 'environment', 'enrollmentUrl', 'allowedHost', 'challengeUrl', 'labBase', 'demoUser', 'operation', 'signedUrl', 'expectedSignerDigest',
] as const;

const REQUIRED = ['organization', 'app', 'environment', 'enrollmentUrl', 'allowedHost', 'challengeUrl', 'labBase'] as const;

function httpsOnHost(value: string, host: string): boolean {
  const match = /^https:\/\/([^/?#@]+)(?:[/?#]|$)/.exec(value);
  return match !== null && match[1] === host;
}

/** Monta e VALIDA a configuração. Qualquer problema vira {@link LabRefusal}. Só `hml`. */
export function parseLabConfig(input: unknown): LabConfig {
  let raw: unknown = input;
  if (typeof input === 'string') {
    try {
      raw = JSON.parse(input);
    } catch {
      throw new LabRefusal('lab-config.json inválido (não é JSON)');
    }
  }
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) throw new LabRefusal('lab-config.json inválido (não é um objeto)');
  const map = raw as Record<string, unknown>;
  const text = (key: string): string => (typeof map[key] === 'string' ? (map[key] as string).trim() : '');
  const missing = REQUIRED.filter((k) => text(k) === '');
  if (missing.length > 0) throw new LabRefusal(`configuração incompleta: faltam ${missing.join(', ')}`);
  // Regra do laboratório: só HML. Qualquer outro ambiente é recusado antes de criar o SDK.
  if (text('environment') !== REQUIRED_ENVIRONMENT) throw new LabRefusal('RECUSADO: o laboratório só roda em hml');
  const labBase = text('labBase');
  const digest = text('expectedSignerDigest');
  if (digest !== '' && !/^[0-9a-fA-F:]{64,95}$/.test(digest)) throw new LabRefusal('expectedSignerDigest inválido (esperado hex SHA-256)');
  const config: LabConfig = {
    organization: text('organization'),
    app: text('app'),
    environment: text('environment'),
    enrollmentUrl: text('enrollmentUrl'),
    allowedHost: text('allowedHost'),
    challengeUrl: text('challengeUrl'),
    labBase,
    demoUser: text('demoUser') === '' ? 'lab' : text('demoUser'),
    operation: text('operation') === '' ? 'lab_basica' : text('operation'),
    // Sem signedUrl, o POST assinado vai para uma rota que o backend de exemplo tem: /lab/basica.
    signedUrl: text('signedUrl') === '' ? `${labBase}/basica` : text('signedUrl'),
    ...(digest === '' ? {} : { expectedSignerDigest: digest }),
  };
  for (const key of ['enrollmentUrl', 'challengeUrl', 'labBase', 'signedUrl'] as const) {
    if (!httpsOnHost(config[key], config.allowedHost)) throw new LabRefusal(`${key} precisa ser https no host allowedHost`);
  }
  return config;
}

/** `enrollmentUrl` sem o final `/installations`: base das rotas de sessão e reatestação. */
export function baseUrl(config: LabConfig): string {
  return config.enrollmentUrl.endsWith('/installations') ? config.enrollmentUrl.slice(0, -'/installations'.length) : config.enrollmentUrl;
}

/** Os argumentos de `initialize`, com renovação e reatestação derivadas da `enrollmentUrl`. */
export function toInitializeOptions(config: LabConfig): InitializeOptions {
  const base = baseUrl(config);
  return {
    organization: config.organization,
    app: config.app,
    environment: config.environment,
    enrollmentUrl: config.enrollmentUrl,
    allowedHosts: [config.allowedHost],
    renewalUrl: `${base}/sessions`,
    reattestationChallengeUrl: `${base}/reattestations/challenges`,
    reattestationSubmitUrl: `${base}/reattestations`,
    reattestationMinIntervalSeconds: 60,
  };
}

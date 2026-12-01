// O valor de `x-sentomaru-signals` a partir do snapshot de `collectSignalsSnapshot`, no formato do `SignalsHeader.cs`
// do .NET híbrido (signals-observation-schema-v1): membros em ordem fixa, chaves de detalhe ordenadas, ASCII imprimível
// (o resto vira `\uXXXX`), instantes UTC ISO-8601 com milissegundos, `state` em maiúsculas, o `data` da ponte chamado
// `detail`. Mais de 4096 é erro, nunca corte. Não é método da ponte (o facade segue um método por contrato): é auxiliar
// sobre `collectSignalsSnapshot`. O cabeçalho vai em `optional` do `sign` (entra na assinatura) e na requisição, igual.
import { SentomaruError, type SignalsSnapshot, type SnapshotOptions } from './types.ts';

export const SIGNALS_HEADER_NAME = 'x-sentomaru-signals';
export const SIGNALS_HEADER_MAX = 4096;
export const SIGNALS_CATALOG_VERSION = '1.21.0';

const WIRE_STATES: Record<string, string> = {
  detected: 'DETECTED',
  notdetected: 'NOT_DETECTED',
  unknown: 'UNKNOWN',
  unsupported: 'UNSUPPORTED',
  error: 'ERROR',
  stale: 'STALE',
};

function wireState(state: string): string {
  const wire = WIRE_STATES[state.toLowerCase().replace(/[_-]/g, '')];
  if (wire === undefined) throw new SentomaruError('ChannelError', 'signals: unknown state');
  return wire;
}

function instant(text: string): string {
  const ms = Date.parse(text);
  if (Number.isNaN(ms)) throw new SentomaruError('ChannelError', 'signals: instant is not ISO-8601');
  return new Date(ms).toISOString();
}

function quote(text: string): string {
  let out = '"';
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c === 0x22) out += '\\"';
    else if (c === 0x5c) out += '\\\\';
    else if (c >= 0x20 && c <= 0x7e) out += text[i];
    else if (c < 0x20 || c === 0x7f) throw new SentomaruError('InvalidRequest:HEADER_VALUE', 'control character in signals header');
    else out += `\\u${c.toString(16).padStart(4, '0')}`;
  }
  return `${out}"`;
}

/** O valor de `x-sentomaru-signals` a partir do snapshot da ponte. */
export function buildSignalsHeader(snapshot: SignalsSnapshot): string {
  const parts: string[] = [];
  for (const o of snapshot.observations) {
    const data = o.data ?? {};
    const detail = Object.keys(data)
      .sort()
      .map((k) => {
        const v = data[k];
        if (typeof v !== 'string') throw new SentomaruError('ChannelError', 'signals: detail is not text');
        return `${quote(k)}:${quote(v)}`;
      })
      .join(',');
    parts.push(
      `{"capabilityId":${quote(o.capabilityId)},"version":${quote(o.version)},"state":${quote(wireState(o.state))},` +
        `"source":${quote(o.source)},"observedAt":${quote(instant(o.observedAt))},"detail":{${detail}}}`,
    );
  }
  const duration = Math.max(0, Math.trunc(Number(snapshot.durationMs) || 0));
  const value =
    `{"catalogVersion":${quote(SIGNALS_CATALOG_VERSION)},"collectedAt":${quote(instant(snapshot.collectedAt))},` +
    `"durationMs":${duration},"observations":[${parts.join(',')}]}`;
  if (value.length > SIGNALS_HEADER_MAX) throw new SentomaruError('InvalidRequest:HEADER_VALUE', `signals header longer than ${SIGNALS_HEADER_MAX}`);
  return value;
}

/** O `optional` do `sign`: as entradas do chamador mais este cabeçalho. O chamador não pode trazer o seu. */
export function mergeSignalsOptional(optional: Record<string, string> | undefined, headerValue: string): Record<string, string> {
  const map: Record<string, string> = {};
  for (const [k, v] of Object.entries(optional ?? {})) {
    if (k.toLowerCase() === SIGNALS_HEADER_NAME) throw new SentomaruError('InvalidRequest:HEADER_NAME', `${SIGNALS_HEADER_NAME} is already in optional`);
    map[k] = v;
  }
  map[SIGNALS_HEADER_NAME] = headerValue;
  return map;
}

/**
 * Como `SignalsHeaderAsync` do .NET: auxiliar sobre `collectSignalsSnapshot`, não método da ponte (o facade segue um método
 * por contrato). Coleta um snapshot e devolve o valor de `x-sentomaru-signals`. `expectedSignerDigests` é o digest de
 * assinatura esperado do app (um ou mais, hex SHA-256), repassado como veio; sem ele o sinal de assinatura não compara.
 */
export async function signalsHeader(
  sdk: { collectSignalsSnapshot(o?: SnapshotOptions): Promise<SignalsSnapshot> },
  options: SnapshotOptions = {},
): Promise<string> {
  return buildSignalsHeader(await sdk.collectSignalsSnapshot(options));
}

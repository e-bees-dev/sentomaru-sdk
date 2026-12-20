// O laboratório de eventos do React Native, sem React nem react-native (testável com `node --test`): cada botão é um
// método de `createLab`. Registra só NOMES e RESULTADOS: nunca valor de sinal, sessionId, chave, assinatura, cabeçalho
// assinado, desafio ou token. Especificação: docs/sdk/lab-eventos-especificacao-2026-11-18.md e -politicas-.
import type { Sentomaru } from '../../src/bridge.ts';
import type { EnrollmentChallenge } from '../../src/types.ts';
import { LabRefusal, REQUIRED_ENVIRONMENT, toInitializeOptions, type LabConfig } from './labConfig.ts';
import { SIGNALS_HEADER_NAME, mergeSignalsOptional, signalsHeader } from '../../src/signalsHeader.ts';

export const LAB_TAG = 'SentomaruLab';
export const SMOKE_TAG = 'SentomaruSmoke';
export const VISIBLE_LINES = 40;
export const WRONG_SIGNER = '0'.repeat(64);
const OPERATION_ID_HEADER = 'x-sentomaru-operation-id';

// ---- Log -------------------------------------------------------------------------------------------------------------

const SECRET_SHAPES: RegExp[] = [
  /[A-Za-z0-9-]+=:[A-Za-z0-9+/=_-]{8,}:/g, // valor de cabeçalho assinado (sig1=:...:, sha-256=:...:)
  /(?:Signature|Signature-Input|Content-Digest|Authorization)\s*[:=]\s*\S+/gi,
  /\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b/g, // UUID
  /\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}(?:\.[A-Za-z0-9_-]*)?/g, // JWT
  /\b(?:sess|sid|session)[-_=:][A-Za-z0-9_-]{4,}/gi, // identificador de sessão
];
const LONG_RUN = /[A-Za-z0-9+/_-]{24,}={0,2}/g;
// Código de recusa do servidor ou do SDK (APP_SIGNING_DIGEST_MISMATCH, session-binding-limit): só letras separadas por _ ou -.
const CODE_SHAPED = /^(?:[A-Z]+(?:_[A-Z]+)+|[a-z]+(?:[-_][a-z]+)+)$/;

/**
 * Rede de segurança do log: o laboratório só deve escrever nomes e resultados, mas um texto de exceção da camada nativa
 * ou do servidor nunca pode levar valor secreto. Troca por `[omitido]` o que tem a forma de um deles; nomes de método,
 * códigos e status HTTP passam.
 */
export function scrubSecrets(text: string): string {
  let out = text;
  for (const shape of SECRET_SHAPES) out = out.replace(shape, '[omitido]');
  return out.replace(LONG_RUN, (run) => {
    if (CODE_SHAPED.test(run)) return run; // nosemgrep: detect-redos -- medido linear no V8 com entrada maliciosa; só roda no app de laboratório
    return /^[A-Za-z]+$/.test(run) && run.length < 40 ? run : '[omitido]';
  });
}

/** Para onde vai cada linha: o log do aparelho com a tag e o arquivo `lab.log` (o módulo nativo faz as duas coisas). */
export interface LabPlatform {
  os: 'android' | 'ios';
  log(tag: string, line: string): void;
}

export class LabLog {
  private readonly lines: string[] = [];
  private readonly listeners = new Set<() => void>();
  private readonly platform: LabPlatform;
  private readonly now: () => Date;
  constructor(platform: LabPlatform, now: () => Date = () => new Date()) {
    this.platform = platform;
    this.now = now;
  }

  /** Uma linha de botão: `SentomaruLab <botão> OK|ERRO <código>|HTTP <status> [detalhe]`. */
  line(text: string): void {
    const clean = scrubSecrets(text);
    this.lines.push(`${this.stamp()} ${clean}`);
    this.emit(LAB_TAG, clean);
    for (const l of this.listeners) l();
  }

  /** Uma linha do protocolo D22: `SentomaruSmoke: SMOKE <fw> <método> OK|FAIL <detalhe>`. */
  smoke(text: string): void {
    this.emit(SMOKE_TAG, scrubSecrets(text));
  }

  /** Posição atual; `summarySince` resume as linhas escritas depois dela (o resumo de um roteiro). */
  mark(): number {
    return this.lines.length;
  }

  /**
   * `ERRO` se algum passo está em ERRO (lista os passos), senão `OK`; sempre conta os `N/A`.
   * Linha: `<hh:mm:ss> <passo> ERRO|N/A|... [detalhe]`.
   */
  summarySince(from: number): { outcome: 'OK' | 'ERRO'; detail: string } {
    const erros: string[] = [];
    let na = 0;
    for (const l of this.lines.slice(from)) {
      const m = /^\S+ (.*?) (ERRO|N\/A)(?:\s|$)/.exec(l);
      if (m === null) continue;
      // "Assinar para outro host" termina em ERRO HostNotAllowed quando o SDK recusa antes de assinar: é o resultado esperado.
      if (m[1] === 'Assinar para outro host' && /hostnotallowed/i.test(l)) continue;
      if (m[2] === 'ERRO') erros.push(m[1]!);
      else na += 1;
    }
    return erros.length === 0 ? { outcome: 'OK', detail: `N/A=${na}` } : { outcome: 'ERRO', detail: `passos em ERRO: ${erros.join(', ')}; N/A=${na}` };
  }

  get all(): readonly string[] {
    return this.lines;
  }
  get visible(): string[] {
    return this.lines.slice(-VISIBLE_LINES);
  }
  subscribe(listener: () => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  private stamp(): string {
    const d = this.now();
    const two = (n: number) => String(n).padStart(2, '0');
    return `${two(d.getHours())}:${two(d.getMinutes())}:${two(d.getSeconds())}`;
  }
  private emit(tag: string, line: string): void {
    try {
      this.platform.log(tag, line);
    } catch {
      // O log do aparelho nunca derruba o laboratório.
    }
  }
}

// ---- HTTP ------------------------------------------------------------------------------------------------------------

export interface LabHttpRequest {
  url: string;
  headers: Record<string, string>;
  body: string;
}
export interface LabHttpResponse {
  status: number;
  body: string;
}
/** POST. Rejeita (sem status) quando a rede falha. */
export type LabHttp = (request: LabHttpRequest) => Promise<LabHttpResponse>;

export interface HttpResult {
  status: number;
  code: string | null;
}
const show = (r: HttpResult): string => `HTTP ${r.status}${r.code === null ? '' : ` [${r.code}]`}`;
const CODE_PATTERN = /"code"\s*:\s*"([A-Za-z0-9_:.-]{1,60})"/;

/** Falha do ambiente (rede, desafio recusado): para o roteiro das políticas. */
export class LabEnvironmentFailure extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'LabEnvironmentFailure';
  }
}

// ---- Botões ----------------------------------------------------------------------------------------------------------

export type LabGroup = 'lifecycle' | 'signals' | 'signed';
export const GROUP_TITLES: Record<LabGroup, string> = {
  lifecycle: 'Ciclo de vida',
  signals: 'Sinais do aparelho (root/jailbreak, depurador, emulador, hook)',
  signed: 'Requisições assinadas (o servidor decide)',
};

export interface LabButton {
  id: string;
  label: string;
  group: LabGroup;
  /** Roda vários passos e escreve as próprias linhas (roteiro completo, eventos das políticas, fumaça D22). */
  composite: boolean;
}

export const LAB_BUTTONS: readonly LabButton[] = [
  { id: 'initialize', label: 'Inicializar', group: 'lifecycle', composite: false },
  { id: 'state', label: 'Estado / motivo de re-inscrição', group: 'lifecycle', composite: false },
  { id: 'enroll', label: 'Enroll (desafio)', group: 'lifecycle', composite: false },
  { id: 'rotate', label: 'Rotacionar chave', group: 'lifecycle', composite: false },
  { id: 'renew', label: 'Renovar sessão', group: 'lifecycle', composite: false },
  { id: 'reattestationDue', label: 'Reatestação devida?', group: 'lifecycle', composite: false },
  { id: 'reset', label: 'Resetar (apaga o estado)', group: 'lifecycle', composite: false },
  { id: 'runAll', label: 'Executar roteiro completo', group: 'lifecycle', composite: true },
  { id: 'runPolicy', label: 'Executar TODOS os eventos das políticas', group: 'lifecycle', composite: true },
  { id: 'smoke', label: 'Executar fumaça D22', group: 'lifecycle', composite: true },
  { id: 'collectSignals', label: 'Coletar sinais', group: 'signals', composite: false },
  { id: 'snapshotRasp', label: 'Snapshot com RASP', group: 'signals', composite: false },
  { id: 'snapshotWrongSigner', label: 'Snapshot: assinatura do app trocada (simula repack)', group: 'signals', composite: false },
  { id: 'signedOk', label: 'POST assinado válido', group: 'signed', composite: false },
  { id: 'tamper', label: 'Corpo adulterado após assinar', group: 'signed', composite: false },
  { id: 'replay', label: 'Repetir a mesma requisição (replay)', group: 'signed', composite: false },
  { id: 'burst', label: 'Rajada de 20 assinadas', group: 'signed', composite: false },
  { id: 'wrongHost', label: 'Assinar para outro host (fora da lista)', group: 'signed', composite: false },
];

const ENV_CODES = new Set([
  'NotInitialized', 'ConfigurationError', 'NetworkUnavailable', 'NotEnrolled', 'EnrollmentRequired', 'KeyInvalidated', 'ChannelError',
]);

function codeOf(e: unknown): string | null {
  const code = (e as { code?: unknown } | null)?.code;
  return typeof code === 'string' ? code : null;
}

/** `ERRO <código> [detalhe curto]` para qualquer exceção. Nunca o texto inteiro de uma resposta. */
export function describeError(e: unknown): string {
  if (e instanceof LabRefusal) return `RECUSADO ${e.message}`;
  if (e instanceof LabEnvironmentFailure) return `ERRO ambiente ${e.message}`;
  const code = codeOf(e);
  if (code !== null) {
    const message = typeof (e as { message?: unknown }).message === 'string' ? (e as Error).message : '';
    // L18: o motivo do 422 hardware-not-proven (token limitado) vem na mensagem do bridge; garante que apareça mesmo com a mensagem cortada.
    const reason = (e as { attestationReason?: unknown }).attestationReason;
    const shown = message !== '' && message !== code ? message.slice(0, 120) : '';
    const extra = typeof reason === 'string' && !shown.includes(`attestation-reason=${reason}`) ? ` attestation-reason=${reason}` : '';
    return `ERRO ${code}${shown !== '' ? ` ${shown}` : ''}${extra}`;
  }
  return `ERRO ${(e as { name?: string } | null)?.name ?? 'excecao'}`;
}

function isEnvironmentFailure(e: unknown): boolean {
  if (e instanceof LabEnvironmentFailure || e instanceof LabRefusal) return true;
  const code = codeOf(e);
  return code !== null && (ENV_CODES.has(code) || code.startsWith('ServerRejected'));
}

const ascii = (text: string): Uint8Array => Uint8Array.from(text, (c) => c.charCodeAt(0) & 0x7f);

interface Captured {
  headers: Record<string, string>;
  body: string;
}

export interface LabDeps {
  sdk: Sentomaru;
  config: LabConfig;
  http: LabHttp;
  platform: LabPlatform;
  log?: LabLog;
  randomHex?: (length: number) => string;
}

export function createLab(deps: LabDeps) {
  const { sdk, config, http, platform } = deps;
  const log = deps.log ?? new LabLog(platform);
  const randomHex =
    deps.randomHex ?? ((n: number) => Array.from({ length: n }, () => Math.floor(Math.random() * 16).toString(16)).join(''));
  let initialized = false;
  let depth = 0;
  let captured: Captured | null = null;
  let environmentFailed = false;
  const busyListeners = new Set<() => void>();
  const setDepth = (delta: number) => {
    depth += delta;
    for (const l of busyListeners) l();
  };

  // ---- HTTP ----------------------------------------------------------------------------------------------------------

  async function post(url: string, body: string, headers: Record<string, string>): Promise<HttpResult> {
    const response = await http({ url, headers: { ...headers, 'Content-Type': 'application/json', 'X-Demo-User': config.demoUser }, body });
    return { status: response.status, code: CODE_PATTERN.exec(response.body)?.[1] ?? null };
  }

  /** Pede um desafio novo (POST, X-Demo-User). A resposta é um OBJETO; vira {@link EnrollmentChallenge}. Nunca registra o valor. */
  async function fetchChallenge(): Promise<EnrollmentChallenge> {
    let response: LabHttpResponse;
    try {
      response = await http({
        url: config.challengeUrl,
        headers: { 'Content-Type': 'application/json', 'X-Demo-User': config.demoUser },
        body: '{}',
      });
    } catch {
      throw new LabEnvironmentFailure('desafio sem resposta');
    }
    if (response.status !== 201) throw new LabEnvironmentFailure(`desafio HTTP ${response.status}`);
    log.line('Desafio HTTP 201 (valores não exibidos)');
    return parseChallenge(response.body);
  }

  async function signedPost(
    url: string,
    jsonBody: string,
    operation: string,
    options: { signals?: boolean; wrongSigner?: boolean; operationId?: string; capture?: boolean } = {},
  ): Promise<HttpResult> {
    let optional: Record<string, string> = {};
    if (options.signals) {
      const header = await signalsHeader(sdk, {
        rasp: true,
        // E05 troca o digest; nos demais, o digest real do lab-config (se houver) faz o sinal bater com o APK.
        expectedSignerDigests: options.wrongSigner ? [WRONG_SIGNER] : config.expectedSignerDigest ? [config.expectedSignerDigest] : undefined,
      });
      optional = mergeSignalsOptional(optional, header);
    }
    if (options.operationId !== undefined) optional[OPERATION_ID_HEADER] = options.operationId;
    const headers = await sdk.sign({
      method: 'POST',
      targetUri: url,
      operation,
      body: ascii(jsonBody),
      optional: Object.keys(optional).length > 0 ? optional : undefined,
    });
    if (options.capture) captured = { headers: { ...headers }, body: jsonBody };
    return post(url, jsonBody, headers);
  }

  const labPost = (route: string, operation: string, options: { signals?: boolean; wrongSigner?: boolean; operationId?: string } = {}) =>
    signedPost(`${config.labBase}/${route}`, `{"lab":"${operation}"}`, operation, options);
  const unsignedPost = (route: string, operation: string) => post(`${config.labBase}/${route}`, `{"lab":"${operation}"}`, {});

  async function burst(url: string, operation: string): Promise<[number, number]> {
    let ok = 0;
    let refused = 0;
    for (let i = 0; i < 20; i++) {
      const r = await signedPost(url, `{"lab":"burst${i}"}`, operation);
      if (r.status >= 200 && r.status < 300) ok++;
      else refused++;
    }
    return [ok, refused];
  }

  // ---- Ciclo de vida -------------------------------------------------------------------------------------------------

  async function initialize(): Promise<void> {
    // Regra do laboratório: só HML. Qualquer outro ambiente é recusado aqui, antes de chamar o SDK.
    if (config.environment !== REQUIRED_ENVIRONMENT) {
      log.line('Inicializar RECUSADO o laboratório só roda em hml');
      throw new LabRefusal('ambiente diferente de hml');
    }
    await sdk.initialize(toInitializeOptions(config));
    initialized = true;
    log.line('Inicializar OK');
  }

  async function state(): Promise<void> {
    const st = await sdk.state();
    const why = await sdk.reenrollmentReason();
    log.line(`Estado OK ${st}${why ? ` (motivo de re-inscrição: ${why})` : ''}`);
  }

  async function enroll(): Promise<void> {
    const grant = await sdk.enroll({ challenge: await fetchChallenge() });
    log.line(`Enroll OK campos: ${Object.keys(grant).join(',')}`);
  }

  async function rotate(): Promise<void> {
    const grant = await sdk.rotate({ challenge: await fetchChallenge() });
    log.line(`Rotacionar chave OK campos: ${Object.keys(grant).join(',')}`);
  }

  async function renew(): Promise<void> {
    await sdk.renewSession();
    log.line('Renovar sessão OK');
  }

  async function reattestationDue(): Promise<void> {
    log.line(`Reatestação devida? OK ${await sdk.reattestationDue()}`);
  }

  async function reset(): Promise<void> {
    await sdk.reset();
    log.line('Resetar OK (o próximo enroll cria identidade nova)');
  }

  /** Inicializa e inscreve sozinho se preciso (roteiro das políticas e disparo sem toque). */
  async function ensureReady(): Promise<void> {
    if (!initialized) {
      log.line('(inicializando sozinho)');
      await initialize();
    }
    if (String(await sdk.state()).toLowerCase() !== 'enrolled') {
      log.line('(inscrevendo sozinho)');
      await enroll();
    }
  }

  // ---- Sinais --------------------------------------------------------------------------------------------------------

  async function collectSignals(): Promise<void> {
    const list = await sdk.collectSignals();
    log.line(`Coletar sinais OK ${list.length} sinal(is)`);
  }

  async function snapshotRasp(): Promise<void> {
    const s = await sdk.collectSignalsSnapshot({ rasp: true });
    log.line(`Snapshot com RASP OK ${s.observations.length} observação(ões)`);
  }

  async function snapshotWrongSigner(): Promise<void> {
    const s = await sdk.collectSignalsSnapshot({ rasp: true, expectedSignerDigests: [WRONG_SIGNER] });
    log.line(`Snapshot com assinatura do app trocada OK ${s.observations.length} observação(ões) (o sinal de assinatura deve divergir)`);
  }

  // ---- Assinadas -----------------------------------------------------------------------------------------------------

  async function signedOk(): Promise<void> {
    const r = await signedPost(config.signedUrl, '{"lab":"ok"}', config.operation, { capture: true });
    log.line(`POST assinado válido ${show(r)} (cabeçalhos: ${capturedNames()})`);
  }

  async function tamper(): Promise<void> {
    if (captured === null) {
      log.line('Corpo adulterado ERRO sem-base rode antes o POST assinado válido');
      return;
    }
    const r = await post(config.signedUrl, '{"lab":"ADULTERADO"}', captured.headers);
    log.line(`Corpo adulterado após assinar ${show(r)} (esperado: recusa, assinatura inválida)`);
  }

  async function replay(): Promise<void> {
    if (captured === null) {
      log.line('Repetir a mesma requisição ERRO sem-base rode antes o POST assinado válido');
      return;
    }
    const r = await post(config.signedUrl, captured.body, captured.headers);
    log.line(`Repetir a mesma requisição ${show(r)} (esperado: recusa por repetição)`);
  }

  async function burstButton(): Promise<void> {
    const [ok, refused] = await burst(config.signedUrl, config.operation);
    log.line(`Rajada de 20 assinadas OK ${ok} aceitas, ${refused} recusadas`);
  }

  async function wrongHost(): Promise<void> {
    // O SDK recusa antes de assinar; nada é enviado.
    try {
      await sdk.sign({ method: 'POST', targetUri: 'https://example.com/lab', operation: config.operation, body: ascii('{}') });
      log.line('Assinar para outro host ERRO inesperado assinou (esperado: o SDK recusa antes de assinar)');
    } catch (e) {
      const code = codeOf(e);
      if (code === null) throw e;
      log.line(`Assinar para outro host ERRO ${code} (esperado: o SDK recusa antes de assinar)`);
    }
  }

  function capturedNames(): string {
    const wanted = ['signature', 'signature-input', 'content-digest', 'x-sentomaru-signals', 'authorization'];
    return Object.keys(captured?.headers ?? {})
      .filter((k) => wanted.includes(k.toLowerCase()))
      .join(',');
  }

  // ---- Execução de botões --------------------------------------------------------------------------------------------

  const actions: Record<string, () => Promise<void>> = {
    initialize,
    state,
    enroll,
    rotate,
    renew,
    reattestationDue,
    reset,
    runAll: () => runAll(),
    runPolicy: () => runPolicyEvents(),
    smoke: () => smoke(),
    collectSignals,
    snapshotRasp,
    snapshotWrongSigner,
    signedOk,
    tamper,
    replay,
    burst: burstButton,
    wrongHost,
  };

  /** Roda um botão: marca ocupado, registra o erro e nunca deixa uma exceção escapar. */
  async function run(name: string, action: () => Promise<void>): Promise<void> {
    setDepth(1);
    try {
      await action();
    } catch (e) {
      log.line(`${name} ${describeError(e)}`);
    } finally {
      setDepth(-1);
    }
  }

  /** Como a tela roda: os simples passam por `run`; os compostos cuidam de si. */
  async function press(id: string): Promise<void> {
    const button = LAB_BUTTONS.find((b) => b.id === id);
    const action = actions[id]; // nosemgrep: unsafe-dynamic-method -- id conferido antes contra a lista fixa LAB_BUTTONS
    if (button === undefined || action === undefined) throw new Error(`botão desconhecido: ${id}`);
    if (button.composite) await action();
    else await run(button.label, action);
  }

  // ---- Roteiro completo ----------------------------------------------------------------------------------------------

  async function runAll(): Promise<void> {
    const steps: [string, () => Promise<void>][] = [
      ['Inicializar', initialize],
      ['Estado', state],
      ['Enroll', enroll],
      ['Estado', state],
      ['Coletar sinais', collectSignals],
      ['Snapshot com RASP', snapshotRasp],
      ['Snapshot com assinatura trocada', snapshotWrongSigner],
      ['Renovar sessão', renew],
      ['Reatestação devida?', reattestationDue],
      ['POST assinado válido', signedOk],
      ['Corpo adulterado', tamper],
      ['Repetir a mesma requisição', replay],
      ['Rajada de 20', burstButton],
      ['Assinar para outro host', wrongHost],
      ['Rotacionar chave', rotate],
    ];
    setDepth(1);
    try {
      const from = log.mark();
      for (const [name, action] of steps) await run(name, action);
      const { outcome, detail } = log.summarySince(from);
      log.line(`ROTEIRO COMPLETO ${outcome} ${detail}`);
    } finally {
      setDepth(-1);
    }
  }

  /** Disparo sem toque: `labauto` = roteiro completo; `labpolicy` = roteiro e eventos das políticas. */
  async function runLaunch(flags: { auto: boolean; policy: boolean }): Promise<void> {
    if (flags.policy) {
      await runAll();
      await runPolicyEvents();
    } else if (flags.auto) {
      await runAll();
    }
  }

  // ---- Eventos das políticas (E01 a E15) -----------------------------------------------------------------------------

  async function event(id: string, what: string, expected: string, action: () => Promise<string>): Promise<void> {
    let got: string;
    try {
      got = await action();
    } catch (e) {
      got = describeError(e);
      if (isEnvironmentFailure(e) || codeOf(e) === null) environmentFailed = true;
    }
    log.line(`${id} ${what} ${got} (esperado: ${expected})`);
  }

  async function step(id: string, what: string, expected: string, action: () => Promise<string>): Promise<boolean> {
    await event(id, what, expected, action);
    if (environmentFailed) {
      log.line(`PARADO no ${id}: falha de ambiente, não decisão do servidor`);
      return false;
    }
    return true;
  }

  async function runPolicyEvents(): Promise<void> {
    environmentFailed = false;
    setDepth(1);
    try {
      log.line('== EVENTOS DAS POLÍTICAS: confira cada um no Console de HML (Confiança / Políticas) ==');
      try {
        await ensureReady();
      } catch (e) {
        log.line(`ABORTADO falha de ambiente antes do E01: ${describeError(e)}`);
        return;
      }
      const first: [string, string, string, () => Promise<string>][] = [
        ['E01', 'sem prova em operação ZeroTrust', '401 proof-required', async () => show(await unsignedPost('basica', 'lab_basica'))],
        ['E02', 'telemetria sem prova (Observe)', '200, registrada como desprotegida', async () => show(await unsignedPost('observar', 'lab_observar'))],
        ['E03', 'assinada válida, sem sinais', '200 (allow) ou regra que exige sinais', async () => show(await labPost('basica', 'lab_basica'))],
        ['E04', 'assinada com sinais RASP', '200 em aparelho saudável; deny se root/debug/emulador', async () => show(await labPost('basica', 'lab_basica', { signals: true }))],
        ['E05', 'assinatura do app trocada nos sinais (repack)', '403 APP_SIGNING_DIGEST_MISMATCH', async () => show(await labPost('basica', 'lab_basica', { signals: true, wrongSigner: true }))],
        ['E06', 'operação sensível com sinais', '200 com hardware/App Attest; 403 HARDWARE_ATTESTATION_REQUIRED sem', async () => show(await labPost('sensivel', 'lab_sensivel', { signals: true }))],
        ['E07', 'alto valor (transferir) com sinais', '200 ou challenge conforme a política', async () => show(await labPost('transferir', 'lab_transferir', { signals: true }))],
      ];
      for (const [id, what, expected, action] of first) if (!(await step(id, what, expected, action))) return;
      const opId = `lab-${randomHex(12)}`;
      const rest: [string, string, string, () => Promise<string>][] = [
        ['E08a', 'repetível, 1ª admissão', '200 primeiraAdmissao=true', async () => show(await labPost('repetivel', 'lab_repetivel', { operationId: opId }))],
        ['E08b', 'repetível, mesma operação (replay legítimo)', '200 primeiraAdmissao=false', async () => show(await labPost('repetivel', 'lab_repetivel', { operationId: opId }))],
        ['E09', 'corpo adulterado após assinar', '401 assinatura inválida', tamperEvent],
        ['E10', 'mesma requisição reenviada (replay)', '409 replay', replayEvent],
        ['E11', 'rajada de 20 assinadas', 'aceitas; limite do servidor pode recusar', async () => {
          const [ok, refused] = await burst(`${config.labBase}/basica`, 'lab_basica');
          return `OK ${ok} aceitas, ${refused} recusadas`;
        }],
        ['E12', 'assinar para host fora da lista', 'HostNotAllowed (o SDK recusa)', async () => {
          try {
            await sdk.sign({ method: 'POST', targetUri: 'https://example.com/lab', operation: config.operation, body: ascii('{}') });
            return 'ERRO inesperado assinou';
          } catch (e) {
            const code = codeOf(e);
            if (code === null) throw e;
            return `ERRO ${code}`;
          }
        }],
        ['E13', 'rotação de chave', 'OK, nova chave', async () => {
          await sdk.rotate({ challenge: await fetchChallenge() });
          return 'OK';
        }],
        ['E14', 'reset + novo enroll (rotatividade de instalação) x3', '3 instalações novas; regra de volume pode agir', async () => {
          for (let i = 0; i < 3; i++) {
            await sdk.reset();
            await sdk.enroll({ challenge: await fetchChallenge() });
          }
          return 'OK 3 enrolls';
        }],
        ['E15', 'reatestação', 'OK ou Unimplemented (iOS)', async () => {
          try {
            const outcome = await sdk.reattest();
            return outcome.outcome === 'refused' ? 'ERRO recusada pelo servidor' : `OK ${outcome.outcome}`;
          } catch (e) {
            if (codeOf(e) === 'Unimplemented') return 'OK Unimplemented (iOS)';
            throw e;
          }
        }],
      ];
      for (const [id, what, expected, action] of rest) if (!(await step(id, what, expected, action))) return;
      log.line('== FIM. Eventos que dependem do aparelho (root, depurador, emulador, hook): ver a lista do roteiro. ==');
    } finally {
      setDepth(-1);
    }
  }

  async function tamperEvent(): Promise<string> {
    // Assina um corpo SEM enviar; envia outro corpo com a assinatura do primeiro.
    const url = `${config.labBase}/basica`;
    const headers = await sdk.sign({ method: 'POST', targetUri: url, operation: 'lab_basica', body: ascii('{"lab":"x"}') });
    return show(await post(url, '{"lab":"ADULTERADO"}', headers));
  }

  async function replayEvent(): Promise<string> {
    const url = `${config.labBase}/basica`;
    const body = '{"lab":"r"}';
    const headers = await sdk.sign({ method: 'POST', targetUri: url, operation: 'lab_basica', body: ascii(body) });
    const first = await post(url, body, headers);
    const second = await post(url, body, headers);
    return `1ª ${show(first)}, reenvio ${show(second)}`;
  }

  // ---- Fumaça D22 ----------------------------------------------------------------------------------------------------

  /**
   * Subconjunto offline do contrato (`initialize`, `state`, `collectSignals`, `collectSignalsSnapshot`, `sessionId`).
   * Imprime as linhas do protocolo de D22_SMOKE_APARELHO.md (fumaça D22) com a tag `SentomaruSmoke`: só o nome do método
   * e o resultado, nunca valor.
   */
  async function smoke(): Promise<void> {
    const check = async (method: string, call: () => Promise<unknown>) => {
      try {
        await call();
        log.smoke(`SMOKE rn ${method} OK`);
      } catch (e) {
        log.smoke(`SMOKE rn ${method} FAIL ${codeOf(e) ?? (e as { name?: string } | null)?.name ?? 'erro'}`);
      }
    };
    await check('initialize', async () => {
      if (config.environment !== REQUIRED_ENVIRONMENT) throw new LabRefusal('ambiente diferente de hml');
      await sdk.initialize(toInitializeOptions(config));
      initialized = true;
    });
    await check('state', () => sdk.state());
    await check('collectSignals', () => sdk.collectSignals());
    await check('collectSignalsSnapshot', () => sdk.collectSignalsSnapshot());
    await check('sessionId', () => sdk.sessionId());
    log.smoke('SMOKE rn DONE');
    log.line('Fumaça D22 OK concluída (ver a tag SentomaruSmoke no log do aparelho)');
  }

  return {
    log,
    buttons: LAB_BUTTONS,
    press,
    run,
    runAll,
    runPolicyEvents,
    runLaunch,
    smoke,
    ensureReady,
    isBusy: () => depth > 0,
    onBusyChange(listener: () => void): () => void {
      busyListeners.add(listener);
      return () => busyListeners.delete(listener);
    },
  };
}

export type Lab = ReturnType<typeof createLab>;

/** A resposta do desafio como {@link EnrollmentChallenge} (objeto, nunca texto): `challengeId`→`id`, `challenge`→`token`,
 * `attestationChallenge`→`attestationChallengeB64`, `expiresAt`→`expiresAtEpochMs`. */
export function parseChallenge(body: unknown): EnrollmentChallenge {
  let decoded: unknown = body;
  if (typeof body === 'string') {
    try {
      decoded = JSON.parse(body);
    } catch {
      throw new LabEnvironmentFailure('resposta do desafio não é JSON');
    }
  }
  if (typeof decoded !== 'object' || decoded === null || Array.isArray(decoded)) {
    throw new LabEnvironmentFailure('resposta do desafio não é um objeto');
  }
  const map = decoded as Record<string, unknown>;
  const field = (names: string[]): string | null => {
    for (const n of names) {
      const v = map[n];
      if (typeof v === 'string' && v !== '') return v;
    }
    return null;
  };
  const id = field(['challengeId', 'id']);
  const token = field(['challenge', 'token']);
  const attestation = field(['attestationChallenge', 'attestationChallengeB64']);
  const expires = field(['expiresAt']);
  if (id === null || token === null || attestation === null || expires === null) {
    throw new LabEnvironmentFailure('resposta do desafio incompleta');
  }
  const expiresAtEpochMs = Date.parse(expires);
  if (Number.isNaN(expiresAtEpochMs) || !/^[A-Za-z0-9+/_-]+={0,2}$/.test(attestation)) {
    throw new LabEnvironmentFailure('resposta do desafio com formato inválido');
  }
  return { id, token, expiresAtEpochMs, attestationChallengeB64: attestation };
}

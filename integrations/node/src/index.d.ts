/** Tipos de `sentomaru-adapter` (nome provisório). Sem dependências de framework. */

export interface Logger {
  info(...args: unknown[]): void;
  warn(...args: unknown[]): void;
  error(...args: unknown[]): void;
}

export interface CallerContext {
  subject: string;
  tenant: string;
}

export interface SentomaruConfigInput {
  /** `production` (padrão) ou `development`. Nunca inferido de NODE_ENV. Só `development` aceita failOpen, allowAnonymousContext, http e enabled=false sem reconhecimento. */
  environment?: 'production' | 'development';
  enabled?: boolean;
  /** Obrigatório com `enabled: false` fora de development: chave de emergência reconhecida, registrada em Error. */
  disabledAcknowledged?: boolean;
  /** Base https do serviço privado do Sentomaru. */
  baseAddress: string;
  /** Base https pública que o app assina (origem; o caminho vem da requisição). Fora de development: ela ou `knownProxies`. */
  publicBaseUrl?: string;
  /** IPs dos proxies cujo X-Forwarded-Proto/Host valem. */
  knownProxies?: string[];
  org: string;
  app: string;
  /** Ambiente do escopo Sentomaru (`hml`, `prod`...), não confundir com `environment`. */
  env: string;
  /** Token Bearer de workload; leia do secret store. */
  workloadToken: string;
  timeoutMs?: number;
  enrollmentTimeoutMs?: number;
  failOpen?: boolean;
  allowAnonymousContext?: boolean;
  tokenBindingIdpIssuer?: string;
  subjectClaims?: string[];
  tenantClaims?: string[];
  contextResolver?: (principal: unknown, request: SentomaruRequest) => Partial<CallerContext> | undefined;
  getPrincipal?: (req: any) => unknown;
  /** Obrigatório para o desafio de inscrição: devolva `null` para seguir ou `{ status, body }` para recusar. */
  authorizeCaller?: (caller: CallerContext, request: SentomaruRequest) => null | undefined | { status?: number; body?: unknown } | Promise<null | undefined | { status?: number; body?: unknown }>;
  challengeHandler?: (context: { operation: string; kind: 'step_up'; reasonCodes: string[]; request: SentomaruRequest; principal: unknown }) => 'proceed' | 'refuse' | Promise<'proceed' | 'refuse'>;
  onDecision?: (event: DecisionEvent) => void;
  logger?: Partial<Logger>;
  fetch?: typeof fetch;
  client?: SentomaruClient;
}

/**
 * Evento da métrica local de decisão (rótulos fechados). `code` só na recusa: um de `DECISION_CODES` ou `other`; `null` quando segue.
 * Nunca leva sujeito, tenant, token, caminho nem corpo, e nada vai ao Sentomaru.
 */
export interface DecisionEvent {
  operation: string;
  /** `refused` ou o motivo de seguir (`verified`, `step_up_proceeded`, `observe`, `fail_open`, `disabled`). */
  outcome: string;
  status: number;
  code: string | null;
}

export const DECISION_CODES: readonly string[];
export function decisionCode(code: unknown): string;

export interface SentomaruRequest {
  method: string;
  /** request-target cru (caminho + query), com o ponto de montagem do framework. */
  url: string;
  rawHeaders?: string[];
  headers?: Record<string, string | string[] | undefined>;
  remoteAddress?: string;
  encrypted?: boolean;
  /** Bytes crus recebidos. */
  body?: Uint8Array;
  bodyTooLarge?: boolean;
}

export interface RouteOptions {
  /** `^[a-z0-9_-]{2,32}$`, da declaração da rota (nunca do cabeçalho assinado). */
  operation: string;
  assuranceLevel?: 'zero-trust' | 'observe';
  allowOperationReplay?: boolean;
  publicBaseUrl?: string;
  useChallengeHandler?: boolean;
}

export interface EvaluationResponse {
  proofStatus: string;
  policyStatus: string;
  recommendedAction: string;
  installationId?: string;
  operationId?: string;
  firstAdmission?: boolean;
  challengeKind?: string;
  reasonCodes?: string[];
  policySource?: string;
  /** Repassado como veio; nunca validado nem usado para decidir (Q6). */
  completionReceipt?: unknown;
  [key: string]: unknown;
}

export interface Decision {
  kind: 'proceed' | 'refuse';
  reason: 'verified' | 'observe' | 'disabled' | 'fail_open' | 'step_up_proceeded' | null;
  statusCode: number;
  error: { code: string; attestationReason?: string; challengeKind?: string } | null;
  evaluation: EvaluationResponse | null;
  operationId?: string | null;
  firstAdmission?: boolean | null;
}

export type ClientResult<T> =
  | { ok: true; value: T; status: number }
  | { ok: false; status: number; code: string; attestationReason?: string; retryAfterSeconds?: number };

export interface SentomaruClient {
  evaluate(request: unknown, signal?: AbortSignal): Promise<ClientResult<EvaluationResponse>>;
  issueChallenge(request: unknown, signal?: AbortSignal): Promise<ClientResult<Record<string, unknown>>>;
  completeEnrollment(envelope: unknown, signal?: AbortSignal): Promise<ClientResult<Record<string, unknown>>>;
  renewSession(envelope: unknown, signal?: AbortSignal): Promise<ClientResult<Record<string, unknown>>>;
  releaseOperation(installationId: string, operationId: string, signal?: AbortSignal): Promise<ClientResult<boolean>>;
}

export interface Sentomaru {
  readonly config: Readonly<Record<string, unknown>>;
  readonly client: SentomaruClient | null;
  readonly relay: unknown;
  decide(request: SentomaruRequest, route: RouteOptions, extra?: { principal?: unknown; signal?: AbortSignal }): Promise<Decision>;
}

export function createSentomaru(input: SentomaruConfigInput): Sentomaru;
export class SentomaruConfigError extends Error { readonly errors: readonly string[] }
export class BodyTooLargeError extends Error {}
export class ForwardFormatError extends Error {}
export class MissingRawBodyError extends Error {}

export const MAX_BODY_BYTES: 65536;
export const FORWARDED_HEADERS: ReadonlySet<string>;
export function computeTokenBinding(org: string, app: string, idpIssuer: string, sub?: string | null, tokenIdentifier?: string | null): string | null;
export function captureRawBody(req: any, res: any, buffer: Uint8Array): void;

/** Middleware Express/Connect de uma operação protegida. */
export function protect(sentomaru: Sentomaru, route: RouteOptions): (req: any, res: any, next: (error?: unknown) => void) => Promise<void>;
/** Repasse pronto: POST /challenges, /v1/:org/:app/:env/installations e /sessions. */
export function relay(sentomaru: Sentomaru): (req: any, res: any, next: (error?: unknown) => void) => Promise<void>;
/** Hook `preParsing` do Fastify de uma operação protegida. */
export function protectHook(sentomaru: Sentomaru, route: RouteOptions): (request: any, reply: any, payload: any) => Promise<any>;

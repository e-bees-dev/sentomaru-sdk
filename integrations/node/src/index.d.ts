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

export interface WebCallResult { ok: boolean; status: number; data?: any; outcome?: string; code?: string; reason?: string }
export interface WebPolicyOutcome {
  outcome: '200' | 'enforced' | 'invalid_response' | 'http_error' | 'timeout' | 'error';
  status: number;
  requiresStepUp: boolean;
  failClosedTriggered: boolean;
  response: Record<string, unknown> | null;
}
export interface WebShieldClient {
  relayCspReport(rawReportBody: string | object, contentType?: string): Promise<WebCallResult>;
  /**
   * `asn` (w191, from `edgeAsn`) is sent only when the call is contract v2 (`acceptEnforce`, or `presence`). With `presence` (from
   * buildPresenceAssertion) the call goes as contract v2 (`Sentomaru-Web-Contract: 2`), the only one that carries it.
   */
  evaluateWebPolicy(operation: string, signals: unknown, options?: {
    resilienceMode?: 'fail-open' | 'fail-closed'; asn?: number | null; presence?: PresenceAssertion;
  }): Promise<WebPolicyOutcome>;
  registerWebSessionKey(payload: object): Promise<WebCallResult>;
  /** Fail-open: a timeout or network error answers `{ ok: false, status: 0 }`. */
  deleteWebSessionKey(sessionRef: string): Promise<WebCallResult>;
  issueWebSessionNonce(sessionRef: string): Promise<WebCallResult>;
  checkWebSessionProof(payload: object): Promise<WebCallResult>;
  reportWebLoginFraud(input: {
    subjectId: string; operation: string; subjectLabel?: string; tenantId?: string; browserClass?: string; challengeResult?: string;
    sessionSignals?: object; transactionId?: string; antiAtoSignals?: object;
    /** The web/dbsc/refreshes answer: its two DBSC signals go into webSignals (fraud contract v1.3). */
    dbscRefresh?: { signals?: Array<{ signalId: string; state: string }> } | null;
  }): Promise<WebCallResult>;
  /** Transactional presence (#626). Format refused locally: `{ ok: false, status: 400, code: 'web-presence-format' }`, nothing sent. */
  createPresenceRegistrationChallenge(subjectRef: string): Promise<WebCallResult>;
  registerPresenceCredential(request: PresenceRegistration): Promise<WebCallResult>;
  getPresenceCredentialStatus(subjectRef: string): Promise<WebCallResult>;
  revokePresenceCredentials(subjectRef: string): Promise<WebCallResult>;
  createPresenceChallenge(input: { subjectRef: string; operation: string; operationId: string; payloadDigest: string }): Promise<WebCallResult>;
  /** DBSC (#603/#631), advisory. */
  issueDbscChallenge(sessionRef: string): Promise<WebCallResult>;
  registerDbscSession(input: { sessionRef: string; jwt: string; audience: string }): Promise<WebCallResult>;
  deleteDbscSession(sessionRef: string): Promise<WebCallResult>;
  refreshDbscSession(input: { sessionRef: string; jwt: string; audience: string; networkChanged?: boolean | null }): Promise<WebCallResult>;
}
export interface PresenceRegistration {
  subjectRef: string; rpId: string; origins: string[]; clientDataJson: string; attestationObject: string; credentialId: string;
}
export interface PresenceAssertion {
  subjectRef: string; operationId: string; payloadDigest: string; nonce: string; credentialId: string; origins: string[];
  clientDataJson: string; authenticatorData: string; signature: string;
}
/** Schema sentomaru-web-presence-receipt/2, signed by the Trust receipt key `keyId` (ECDSA P-256, IEEE P1363, base64url). Keep it as it came. */
export interface PresenceReceipt {
  schema: string; scope: string; subjectRef: string; operation: string; operationId: string; payloadDigest: string; nonce: string;
  credentialIdSha256: string; userVerified: boolean; rpId: string; verifiedAt: number; keyId: string; signature: string;
}
export const PRESENCE_RECEIPT_SCHEMA: 'sentomaru-web-presence-receipt/2';
export function isValidPresenceRef(value: unknown): boolean;
export function isValidPresenceOperation(value: unknown): boolean;
export function canonicalBase64Url(text: unknown, length: number): boolean;
export function presencePayloadDigest(payload: string | Uint8Array): string;
export function validPresenceOrigins(origins: unknown): boolean;
export function validPresenceRegistration(request: unknown): boolean;
/** null when a member is out of the format the evaluation route accepts. */
export function buildPresenceAssertion(input: PresenceAssertion): PresenceAssertion | null;
export function presenceReceiptMessage(receipt: unknown): Buffer | null;
/** Offline check with the published Trust public key (PEM, or keyId => PEM | null). Never throws. Proves issuance, not freshness nor this operation. */
export function verifyPresenceReceipt(receipt: PresenceReceipt, publicKey: string | ((keyId: string) => string | null | undefined)): boolean;
export function presenceReceiptMatches(receipt: PresenceReceipt,
  expected: { scope: string; subjectRef: string; operation: string; operationId: string; payloadDigest: string }): boolean;
export function dbscSignalPairs(refresh: unknown): Array<{ signalId: string; state: string }>;
export function dbscWebSignals(refresh: unknown): { dbscBindingDowngrade?: boolean; dbscSessionHijack?: boolean } | null;
export function createWebShieldClient(options: {
  baseAddress: string; org: string; app: string; env: string; workloadToken: string; acceptEnforce?: boolean; timeoutMs?: number;
  operationResilience?: Record<string, 'fail-open' | 'fail-closed'>; fetchImpl?: typeof fetch;
}): WebShieldClient;
/** The v1 advisory answer (advisory true, mode shadow, a recommendation). */
export function isAdvisoryAnswer(answer: unknown): boolean;
/** The enforced v2 answer: advisory false, mode enforce, recommendation challenge, challengeKind step_up (the .NET IsEnforced). */
export function isEnforcedAnswer(answer: unknown): boolean;
export function webDeviceId(tenantPart?: string, userPart?: string, browserClass?: string): string;
/** 43 base64url characters of HMAC-SHA256 over `domain|part|part` (the .NET `SentomaruWebPseudonym.Derive`). */
export function pseudonymizeRef(hmacKey: string, domain: string, ...parts: string[]): string;
export function antiAtoWebSignals(input?: object): Record<string, unknown> | null;
export function leakedCredentialSignal(result: { checked?: boolean; compromised?: boolean } | null | undefined): { leakedCredentialHit: boolean } | null;
export function edgeWebSignals(headers: object, options?: {
  trustEdgeHeaders?: boolean; sharedSecret?: string | null; trustedProviders?: string[]; datacenterOrTorAsns?: Array<number | string>;
}): Record<string, unknown> | null;
/** w191 (Plano 46 / W-B12): the trusted edge's ASN for the web evaluation's `asn` member; off unless `sendAsn`. */
export function edgeAsn(headers: object, options?: { sendAsn?: boolean; sharedSecret?: string | null }): number | null;
export function createContextRateLimiter(options?: {
  limit?: number; windowMs?: number; mode?: 'observe' | 'enforce'; now?: () => number; onViolation?: (v: object) => void; maxKeys?: number;
}): {
  check(context?: { tenant?: string; subject?: string; session?: string; operation?: string }):
    { allowed: boolean; wouldBlock: boolean; mode: 'observe' | 'enforce'; count: number; limit: number; retryAfterSeconds: number };
  prune(): void;
  readonly size: number;
};
/** Plano 46 / W-B17: resultado do guardrail de LLM/MCP (o mesmo do `SentomaruLlmGuardrailResult` do .NET). */
export interface LlmGuardrailResult { allowed: boolean; promptInjectionSuspected: boolean; findings: string[]; redactedText: string; }
export const LLM_GUARDRAIL_LIMITS: { readonly maxJsonDepth: number; readonly maxJsonStrings: number };
/** Lista de padrões (inglês e português), não um detector: resultado limpo quer dizer "nenhum padrão listado". */
export function looksLikePromptInjection(text: string): boolean;
export function inspectLlmText(input: string | null | undefined, options?: { enforce?: boolean }): LlmGuardrailResult;
/** `document`: o texto JSON (números como escritos) ou um valor já lido. Texto que não é JSON lança SyntaxError. */
export function inspectLlmJson(document: string | unknown, options?: { enforce?: boolean }): LlmGuardrailResult;
/** Ferramenta fora da lista (nome exato): `mcp_tool_not_allowed`. `enforce` padrão `true`. */
export function evaluateMcpToolCall(toolName: string, args: string | unknown, allowedTools: Iterable<string>, options?: { enforce?: boolean }): LlmGuardrailResult;

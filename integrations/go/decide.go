package sentomaru

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Challenge kinds the server sends. The kind is handed on as it came (a well-formed unknown kind is not dropped).
const (
	ChallengeFreshSignals = "fresh_signals"
	ChallengeStepUp       = "step_up"
	ChallengeReattest     = "reattest"
)

// Assurance levels of a route. "" means zero-trust: a missing or refused proof stops the operation.
const (
	AssuranceZeroTrust = "zero-trust"
	AssuranceObserve   = "observe"
)

var (
	kindToken      = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	operationName  = regexp.MustCompile(`^[a-z0-9_-]{2,32}$`)
	credentialCode = map[string]struct{}{"workload-required": {}, "workload-kind": {}, "workload-scope": {}}
)

// DecisionCodes are the refusal codes the decision metric accepts as a label: the ones this package emits and the ones the
// Sentomaru server documents for an evaluation. Any other (a policy reason code, a new server code) becomes "other", so the
// label stays closed. Treat the slice as read-only.
var DecisionCodes = []string{
	"proof-required", "proof-invalid", "caller-context-missing", "body-limit", "forward-format", "integrity-unavailable", "integrity-error",
	"invalid-response", "operation-replayed", "challenge-required", "policy-denied", "message-format", "evaluation-format", "signals-format",
	"request-format", "route-format", "session-unavailable", "session-expired", "installation-suspended", "operation-context",
	"authentication-required", "replay", "hardware-not-proven", "rate-limited", "internal-error", "store-unavailable",
}

var knownCodes = func() map[string]struct{} {
	m := make(map[string]struct{}, len(DecisionCodes))
	for _, c := range DecisionCodes {
		m[c] = struct{}{}
	}
	return m
}()

// DecisionCode is the refusal code as a closed label: a known code, or "other".
func DecisionCode(code string) string {
	if _, ok := knownCodes[code]; ok {
		return code
	}
	return "other"
}

// Route is what the consumer declares for one protected operation. The operation comes from the consumer's route, never
// from the signed header.
type Route struct {
	// Operation matches ^[a-z0-9_-]{2,32}$.
	Operation string
	// AssuranceLevel is "" / "zero-trust" (default) or "observe" (never blocks, only records the verdict).
	AssuranceLevel string
	// AllowOperationReplay lets a repeated, already admitted operation id run again.
	AllowOperationReplay bool
	// PublicBaseURL overrides the configured base for this route.
	PublicBaseURL string
	// DisableChallengeHandler stops this route from asking the step_up hook.
	DisableChallengeHandler bool
}

// APIError is the body of a refusal. Code and status never change; there is no free text from Sentomaru here.
type APIError struct {
	Code              string `json:"code"`
	AttestationReason string `json:"attestationReason,omitempty"`
	ChallengeKind     string `json:"challengeKind,omitempty"`
}

// Observation is the verdict a route in observe mode (or a verified one) leaves for the consumer's own use.
type Observation struct {
	Status         int
	Action         string
	InstallationID string
	ProofStatus    string
	ChallengeKind  string
}

// Decision is the outcome for one request.
type Decision struct {
	// Proceed is true when the operation may run.
	Proceed bool
	// Reason is, when proceeding: verified, step_up_proceeded, observe, fail_open or disabled.
	Reason     string
	StatusCode int
	Error      *APIError
	Evaluation *Evaluation
	// OperationID and FirstAdmission come from the evaluation (the idempotency of a signed operation id).
	OperationID     string
	FirstAdmission  *bool
	Observation     *Observation
	StepUpProceeded bool
}

func proceedWith(reason string, e *Evaluation) Decision {
	return Decision{Proceed: true, Reason: reason, StatusCode: 200, Evaluation: e}
}

func refuseWith(status int, e *APIError, ev *Evaluation) Decision {
	return Decision{StatusCode: status, Error: e, Evaluation: ev}
}

func refusal(status int, code string) Decision { return refuseWith(status, &APIError{Code: code}, nil) }

// RawChallengeKind is the kind as the server sent it, if it is a kind token (lower case letters, digits and '_'); otherwise "".
func RawChallengeKind(v string) string {
	if kindToken.MatchString(v) {
		return v
	}
	return ""
}

func reserved(v string) bool {
	switch normalizeName(v) {
	case "anonymous", "default":
		return true
	}
	return false
}

// IsUsableCaller: subject and tenant present, not blank and not a reserved name ("anonymous", "default", compared after
// a compatibility fold and without case).
func IsUsableCaller(subject, tenant string) bool {
	return trimmed(subject) != "" && trimmed(tenant) != "" && !reserved(subject) && !reserved(tenant)
}

func (s *settings) callerOf(p Principal, r *Request) Caller {
	if s.ContextResolver != nil {
		return s.ContextResolver(p, r)
	}
	first := func(names []string) string {
		for _, n := range names {
			if v, ok := claimString(p, n); ok && v != "" {
				return v
			}
		}
		return ""
	}
	return Caller{Subject: first(s.subjectClaims), Tenant: first(s.tenantClaims)}
}

// notices are process-wide warnings: the default policy once; a missing caller at most once a minute.
type notices struct {
	mu                  sync.Mutex
	defaultPolicyWarned bool
	missingCallerAt     time.Time
}

func newNotices() *notices { return &notices{} }

func (n *notices) firstDefaultPolicy() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.defaultPolicyWarned {
		return false
	}
	n.defaultPolicyWarned = true
	return true
}

func (n *notices) missingCallerLogDue(now time.Time) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.missingCallerAt.IsZero() && now.Sub(n.missingCallerAt) < time.Minute {
		return false
	}
	n.missingCallerAt = now
	return true
}

type engine struct {
	s       *settings
	client  Client
	notices *notices
}

func (g *engine) record(operation string, d Decision) Decision {
	if g.s.OnDecision == nil {
		return d
	}
	func() {
		defer func() { _ = recover() }() // a metric never changes the decision
		outcome, code := "refused", ""
		if d.Proceed {
			outcome = d.Reason
		} else {
			raw := ""
			if d.Error != nil {
				raw = d.Error.Code
			}
			// closed labels only: never subject, tenant, token, path or body
			code = DecisionCode(raw)
		}
		g.s.OnDecision(DecisionEvent{Operation: operation, Outcome: outcome, Status: d.StatusCode, Code: code})
	}()
	return d
}

type evalOutcome struct {
	value     *Evaluation
	failed    bool
	status    int
	code      string
	reason    string
	bodyLimit bool
	canceled  bool
}

// decide is the decision for one request, without a framework: what the middleware answers for the same request. One call
// evaluates at most once (one nonce). What happens after the operation (releasing the operation id after a 5xx) is the caller's.
func (g *engine) decide(ctx context.Context, req *Request, route Route, principal Principal) Decision {
	s, log := g.s, g.s.logger
	op := route.Operation
	if !operationName.MatchString(op) {
		log.Error("Sentomaru: nome de operação inválido na rota (use ^[a-z0-9_-]{2,32}$); recusando.")
		return g.record("invalid", refusal(503, "integrity-unavailable"))
	}
	finish := func(d Decision) Decision { return g.record(op, d) }

	if !s.enabled() {
		if s.development {
			log.Warn("Sentomaru desabilitado (development); " + op + " está sem proteção.")
			return finish(proceedWith("disabled", nil))
		}
		if !s.DisabledAcknowledged {
			log.Error("Sentomaru desabilitado sem disabledAcknowledged fora de development; recusando " + op + ".")
			return finish(refusal(503, "integrity-unavailable"))
		}
		log.Error("Sentomaru DESABILITADO (chave de emergência reconhecida): " + op + " roda sem verificação.")
		return finish(proceedWith("disabled", nil))
	}

	hasProof := req.hasProofHeaders()
	if route.AssuranceLevel == AssuranceObserve {
		observed := g.observeOnly(ctx, req, route, principal, hasProof)
		d := proceedWith("observe", observed)
		if observed != nil {
			d.Observation = observationOf(observed)
		}
		return finish(d)
	}
	if g.client == nil {
		log.Error("Cliente Sentomaru não configurado; recusando a operação protegida " + op + ".")
		return finish(refusal(503, "integrity-unavailable"))
	}
	// A missing proof is always 401: FailOpen covers a Sentomaru outage, never a missing proof.
	if !hasProof {
		return finish(refusal(401, "proof-required"))
	}
	caller, ok := g.callerFor(req, op, principal)
	if !ok {
		return finish(refusal(403, "caller-context-missing"))
	}
	res := g.evaluate(ctx, req, route, principal, caller)
	if res.bodyLimit {
		return finish(refusal(413, "body-limit"))
	}
	if res.canceled {
		log.Warn("Sentomaru: a requisição foi cancelada antes da decisão em " + op + "; recusando.")
		return finish(refusal(503, "integrity-unavailable"))
	}
	if res.failed {
		if res.status == 503 && s.FailOpen {
			if s.development {
				log.Warn("Sentomaru indisponível; failOpen (development) deixa " + op + " rodar sem verificação.")
				return finish(proceedWith("fail_open", nil))
			}
			log.Error("failOpen é ignorado fora de development; recusando " + op + ".")
		}
		if _, isCredential := credentialCode[res.code]; isCredential {
			// The credential is THIS backend's. A 401 that reaches the app can be read as "log the user out", so it becomes
			// 503 integrity-unavailable with an error record (a deliberate difference from the .NET adapter, which passes it on).
			log.Error("Sentomaru recusou a credencial de workload deste backend (" + res.code + "); " + op + " responde 503.")
			return finish(refusal(503, "integrity-unavailable"))
		}
		status := res.status
		if status <= 0 {
			status = 403
		}
		code := res.code
		if code == "" {
			code = "integrity-error"
		}
		return finish(refuseWith(status, &APIError{Code: code, AttestationReason: res.reason}, nil))
	}

	ev := res.value
	if ev.PolicySource == "default" && g.notices.firstDefaultPolicy() {
		log.Warn("Sentomaru: nenhuma política publicada para este escopo; vale a política padrão embutida (aviso uma vez por processo).")
	}
	withExtra := func(d Decision) Decision {
		if ev.OperationID != nil {
			d.OperationID = *ev.OperationID
		}
		d.FirstAdmission = ev.FirstAdmission
		d.Observation = observationOf(ev)
		return d
	}

	switch ev.RecommendedAction {
	case "allow", "shadow":
		if ev.FirstAdmission != nil && !*ev.FirstAdmission && !route.AllowOperationReplay {
			log.Info("Sentomaru: " + op + " repetiu um id de operação já admitido; não roda de novo.")
			return finish(withExtra(refuseWith(409, &APIError{Code: "operation-replayed"}, ev)))
		}
		if ev.RecommendedAction == "shadow" {
			log.Info("Sentomaru shadow para " + op + ": " + ev.PolicyStatus)
		}
		return finish(withExtra(proceedWith("verified", ev)))
	case "challenge":
		kind := RawChallengeKind(ev.ChallengeKind)
		if !route.DisableChallengeHandler && kind == ChallengeStepUp && g.stepUpProceeds(ctx, req, op, principal, ev) {
			log.Info("Sentomaru step_up para " + op + ": o gancho do consumidor deixou seguir.")
			d := withExtra(proceedWith("step_up_proceeded", ev))
			d.StepUpProceeded = true
			return finish(d)
		}
		shown := kind
		if shown == "" {
			shown = "nenhum"
		}
		log.Warn("Sentomaru exige desafio em " + op + " (tipo " + shown + ").")
		return finish(withExtra(refuseWith(401, &APIError{Code: "challenge-required", ChallengeKind: kind}, ev)))
	default:
		log.Warn("Sentomaru negou " + op + ". Motivo: " + strings.Join(ev.ReasonCodes, ","))
		first := "policy-denied"
		if len(ev.ReasonCodes) > 0 {
			first = ev.ReasonCodes[0]
		}
		return finish(withExtra(refuseWith(403, &APIError{Code: first}, ev)))
	}
}

func observationOf(e *Evaluation) *Observation {
	o := &Observation{Status: 200, Action: e.RecommendedAction, InstallationID: e.InstallationID, ProofStatus: e.ProofStatus}
	if e.RecommendedAction == "challenge" {
		o.ChallengeKind = RawChallengeKind(e.ChallengeKind)
	}
	return o
}

func (g *engine) callerFor(req *Request, op string, principal Principal) (Caller, bool) {
	s := g.s
	c := s.callerOf(principal, req)
	if IsUsableCaller(c.Subject, c.Tenant) {
		return c, true
	}
	if s.development && s.AllowAnonymousContext {
		s.logger.Warn("Sentomaru: sem contexto de chamador em " + op + "; allowAnonymousContext (development) usa placeholders.")
		if trimmed(c.Subject) == "" {
			c.Subject = "development-anonymous"
		}
		if trimmed(c.Tenant) == "" {
			c.Tenant = "development-default"
		}
		return c, true
	}
	if g.notices.missingCallerLogDue(time.Now()) {
		s.logger.Error("Sentomaru: sem sujeito/tenant da sessão autenticada em " + op + " (caller-context-missing; no máximo uma vez por minuto). " +
			"Autentique a rota ou configure ContextResolver para ler suas claims.")
	}
	return Caller{}, false
}

// evaluate builds the envelope and calls Sentomaru. A panic in the client, a cancelled context or any slip ends as a
// 503 integrity-unavailable: nothing here turns into an allow.
func (g *engine) evaluate(ctx context.Context, req *Request, route Route, principal Principal, caller Caller) (out evalOutcome) {
	s := g.s
	msg, err := buildForwardedMessage(req, s, route.PublicBaseURL)
	if err != nil {
		var ff *ForwardFormatError
		switch {
		case errors.Is(err, ErrBodyTooLarge):
			return evalOutcome{bodyLimit: true}
		case errors.As(err, &ff):
			return evalOutcome{failed: true, status: 400, code: "forward-format"}
		}
		s.logger.Warn("Sentomaru: falha ao montar o envelope em " + route.Operation + ": " + errKind(err) + ".")
		return evalOutcome{failed: true, status: 503, code: "integrity-unavailable"}
	}
	defer func() {
		if recover() != nil {
			s.logger.Warn("Sentomaru: a avaliação de " + route.Operation + " falhou (exceção no cliente).")
			out = evalOutcome{failed: true, status: 503, code: "integrity-unavailable"}
		}
	}()
	body := EvaluationRequest{Operation: route.Operation, Request: msg, Context: CallerJSON{Subject: caller.Subject, Tenant: caller.Tenant}}
	if hash, ok := s.bindingFor(principal); ok {
		body.ExternalTokenBindingHash = hash
	}
	res := g.client.Evaluate(ctx, body)
	if ctx.Err() != nil {
		// The caller gave up: this is no Sentomaru outage, so FailOpen must not apply.
		return evalOutcome{failed: true, canceled: true}
	}
	if !res.OK {
		return evalOutcome{failed: true, status: res.Status, code: res.Code, reason: res.AttestationReason}
	}
	if res.Value == nil {
		return evalOutcome{failed: true, status: 500, code: "internal-error"}
	}
	return evalOutcome{value: res.Value}
}

func errKind(err error) string {
	if errors.Is(err, ErrMissingRawBody) {
		return "MissingRawBody"
	}
	return "Error"
}

// observeOnly never blocks: it evaluates when there is a proof and only records the verdict.
func (g *engine) observeOnly(ctx context.Context, req *Request, route Route, principal Principal, hasProof bool) *Evaluation {
	log := g.s.logger
	if !hasProof || g.client == nil {
		log.Warn("Sentomaru Observe (sem proteção): " + route.Operation + " rodou sem prova verificável.")
		return nil
	}
	caller, ok := g.callerFor(req, route.Operation, principal)
	if !ok {
		return nil
	}
	res := g.evaluate(ctx, req, route, principal, caller)
	if res.bodyLimit || res.failed {
		why := res.code
		if res.bodyLimit {
			why = "body-limit"
		}
		log.Info("Sentomaru Observe (sem proteção): " + route.Operation + " sem veredito (" + why + ").")
		return nil
	}
	log.Info("Sentomaru Observe (sem proteção): " + route.Operation + " veredito " + res.value.RecommendedAction + ".")
	return res.value
}

// stepUpProceeds is true only when there is a ChallengeHandler and it answers ChallengeProceed. A request with a signed
// operation id never asks the hook: Sentomaru does not admit a challenge, and nothing would keep the operation single-effect.
// A hook that fails or panics refuses.
func (g *engine) stepUpProceeds(ctx context.Context, req *Request, op string, principal Principal, ev *Evaluation) (proceed bool) {
	s := g.s
	if s.ChallengeHandler == nil {
		return false
	}
	if ev.OperationID != nil {
		s.logger.Warn("Sentomaru step_up para " + op + " traz id de operação assinado; o gancho não é chamado.")
		return false
	}
	defer func() {
		if recover() != nil {
			s.logger.Warn("Sentomaru step_up: o gancho falhou em " + op + "; recusando.")
			proceed = false
		}
	}()
	answer, err := s.ChallengeHandler(ctx, ChallengeContext{
		Operation: op, Kind: ChallengeStepUp, ReasonCodes: append([]string(nil), ev.ReasonCodes...), Request: req, Principal: principal,
	})
	if err != nil {
		s.logger.Warn("Sentomaru step_up: o gancho falhou em " + op + "; recusando.")
		return false
	}
	return answer == ChallengeProceed
}

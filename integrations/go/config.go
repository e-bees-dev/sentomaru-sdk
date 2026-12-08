package sentomaru

import (
	"context"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"time"
)

const (
	// EnvironmentProduction is the default. The value is always explicit and never inferred from environment variables,
	// build tags or flags: forgetting to configure it results in the safe mode.
	EnvironmentProduction = "production"
	// EnvironmentDevelopment is the only mode that accepts FailOpen, AllowAnonymousContext, http and no public base URL.
	EnvironmentDevelopment = "development"

	// MaxTimeout is the ceiling of Timeout and EnrollmentTimeout.
	MaxTimeout = 5 * time.Minute

	defaultTimeout           = 2 * time.Second
	defaultEnrollmentTimeout = 10 * time.Second
)

var scopePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// Logger receives the adapter's records. They never carry Authorization, Cookie, the body, the workload token or the subject.
type Logger interface {
	Info(msg string)
	Warn(msg string)
	Error(msg string)
}

type stdLogger struct{}

func (stdLogger) Info(string)    {}
func (stdLogger) Warn(m string)  { log.Print("WARN ", m) }
func (stdLogger) Error(m string) { log.Print("ERROR ", m) }

// Caller is the subject and tenant of the session the consumer authenticated. They are context for the evaluation,
// never proof: the proof is the signed request.
type Caller struct {
	Subject string
	Tenant  string
}

// Principal holds the claims of the session the consumer already authenticated (for example the claims of a validated JWT).
type Principal map[string]any

// Denial is the answer of AuthorizeCaller when the caller may not ask for an enrollment challenge.
type Denial struct {
	Status int
	Body   any
}

// ChallengeAnswer is what ChallengeHandler decides for a step_up challenge.
type ChallengeAnswer int

const (
	ChallengeRefuse ChallengeAnswer = iota
	ChallengeProceed
)

// ChallengeContext is handed to ChallengeHandler. It is called only for the step_up kind, once, and never when the
// signed request carries an operation id.
type ChallengeContext struct {
	Operation   string
	Kind        string
	ReasonCodes []string
	Request     *Request
	Principal   Principal
}

// DecisionEvent is the closed-label metric of a decision: operation, outcome, status and refusal code, nothing else
// (never subject, tenant, token, path or body). It stays in the consumer's process; nothing is sent to Sentomaru.
type DecisionEvent struct {
	Operation string
	Outcome   string
	Status    int
	// Code is the refusal code, one of DecisionCodes or "other"; empty when the decision proceeds.
	Code string
}

// Config is the adapter configuration. The zero value of every safety field is the safe one: production, enabled,
// no fail-open, no anonymous caller.
type Config struct {
	// Environment is "production" (default) or "development".
	Environment string
	// Disabled turns the adapter off. Outside development it needs DisabledAcknowledged.
	Disabled             bool
	DisabledAcknowledged bool
	// FailOpen lets an operation run when Sentomaru is down (HTTP 503). Development only; a missing proof is still 401.
	FailOpen bool
	// AllowAnonymousContext uses placeholders when the session has no subject/tenant. Development only.
	AllowAnonymousContext bool

	// BaseAddress is the Sentomaru service (https outside development).
	BaseAddress string
	// PublicBaseURL is the origin the app signed (the @target-uri base). Required, unless KnownProxies is set, outside development.
	PublicBaseURL string
	// KnownProxies are the IPs of direct peers whose X-Forwarded-Proto/Host may be believed (only without PublicBaseURL).
	KnownProxies []string

	Org, App, Env string
	// WorkloadToken is the Bearer credential of this backend. Read it from the secret store, never from a versioned file.
	WorkloadToken string

	// Timeout (default 2s) and EnrollmentTimeout (default 10s) are limited to 5 minutes; a negative value is invalid.
	Timeout           time.Duration
	EnrollmentTimeout time.Duration

	// TokenBindingIDPIssuer turns on the E-06 token binding hash.
	TokenBindingIDPIssuer string
	// SubjectClaims and TenantClaims name the principal claims that carry the caller (defaults: sub / tenant, tenant_id).
	SubjectClaims []string
	TenantClaims  []string
	// ContextResolver replaces the claim lookup.
	ContextResolver func(Principal, *Request) Caller
	// PrincipalFunc extracts the principal from an http.Request for the net/http middleware. Default: PrincipalFromContext.
	PrincipalFunc func(*http.Request) Principal
	// AuthorizeCaller decides whether the caller may ask for an enrollment challenge. Without it the challenge answers 503.
	AuthorizeCaller func(context.Context, Caller, *Request) *Denial
	// ChallengeHandler is the step_up hook.
	ChallengeHandler func(context.Context, ChallengeContext) (ChallengeAnswer, error)
	// OnDecision receives one event per decision; a panic in it never changes the decision.
	OnDecision func(DecisionEvent)

	// HTTPClient is copied; redirects are always refused so the workload token never follows a Location.
	HTTPClient *http.Client
	Logger     Logger
}

// settings is the validated, immutable configuration.
type settings struct {
	Config
	development       bool
	baseURL           *url.URL
	publicOrigin      string
	proxies           []netip.Addr
	enrollmentTimeout time.Duration
	subjectClaims     []string
	tenantClaims      []string
	logger            Logger
}

func parseURL(value, label string, errs *[]string) *url.URL {
	if value == "" {
		return nil
	}
	u, err := url.Parse(value)
	if err != nil || u.Scheme == "" || u.Host == "" {
		*errs = append(*errs, label+" não é uma URL absoluta válida.")
		return nil
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		*errs = append(*errs, label+" deve ser uma URL http(s).")
		return nil
	}
	if u.User != nil {
		*errs = append(*errs, label+" não pode carregar usuário ou senha.")
	}
	return u
}

func checkTimeout(name string, d time.Duration, errs *[]string) {
	if d <= 0 {
		*errs = append(*errs, name+" deve ser um número positivo (duração).")
	} else if d > MaxTimeout {
		*errs = append(*errs, name+" deve ser de no máximo 5 minutos.")
	}
}

// normalize validates the configuration. It returns every error at once. The messages name the fields as the language-neutral
// contract does (failOpen, baseAddress, publicBaseUrl, timeoutMs...); the README maps them to the Go fields.
func normalize(in Config) (*settings, error) {
	var errs []string
	env := in.Environment
	if env == "" {
		env = EnvironmentProduction
	}
	if env != EnvironmentDevelopment && env != EnvironmentProduction {
		errs = append(errs, "environment deve ser 'development' ou 'production'.")
	}
	dev := env == EnvironmentDevelopment

	timeout, enrollment := in.Timeout, in.EnrollmentTimeout
	if timeout == 0 {
		timeout = defaultTimeout
	}
	if enrollment == 0 {
		enrollment = defaultEnrollmentTimeout
	}
	for _, f := range [][2]string{{"org", in.Org}, {"app", in.App}, {"env", in.Env}} {
		if !scopePattern.MatchString(f[1]) {
			errs = append(errs, f[0]+" é obrigatório (letras, dígitos, '.', '_' e '-', até 64 caracteres).")
		}
	}
	checkTimeout("timeoutMs", timeout, &errs)
	checkTimeout("enrollmentTimeoutMs", enrollment, &errs)

	proxies := make([]netip.Addr, 0, len(in.KnownProxies))
	for _, p := range in.KnownProxies {
		addr, err := netip.ParseAddr(p)
		if err != nil {
			errs = append(errs, "knownProxies: '"+p+"' não é um endereço IP.")
			continue
		}
		proxies = append(proxies, canonicalAddr(addr))
	}

	base := parseURL(in.BaseAddress, "baseAddress", &errs)
	public := parseURL(in.PublicBaseURL, "publicBaseUrl", &errs)

	if in.Disabled {
		if !dev && !in.DisabledAcknowledged {
			errs = append(errs, "enabled=false fora de development exige disabledAcknowledged=true.")
		}
	} else {
		if in.AllowAnonymousContext && !dev {
			errs = append(errs, "allowAnonymousContext=true só é permitido em development.")
		}
		if in.FailOpen && !dev {
			errs = append(errs, "failOpen=true só é permitido em development.")
		}
		if base == nil {
			errs = append(errs, "baseAddress é obrigatório.")
		} else if !dev && base.Scheme != "https" {
			errs = append(errs, "baseAddress deve usar https fora de development.")
		}
		if trimmed(in.WorkloadToken) == "" {
			errs = append(errs, "workloadToken é obrigatório (leia do secret store, nunca de arquivo versionado).")
		}
		if !dev && public == nil && len(in.KnownProxies) == 0 {
			errs = append(errs, "publicBaseUrl ou knownProxies é obrigatório fora de development.")
		}
		if public != nil && !dev && public.Scheme != "https" {
			errs = append(errs, "publicBaseUrl deve usar https fora de development.")
		}
	}
	if len(errs) > 0 {
		return nil, &ConfigError{Errors: errs}
	}

	s := &settings{Config: in, development: dev, baseURL: base, proxies: proxies, logger: in.Logger}
	s.Environment = env
	s.Timeout = timeout
	s.enrollmentTimeout = max(timeout, enrollment)
	if public != nil {
		origin, err := originOf(public)
		if err != nil {
			return nil, &ConfigError{Errors: []string{"publicBaseUrl não é uma URL absoluta válida."}}
		}
		s.publicOrigin = origin
	}
	s.subjectClaims = in.SubjectClaims
	if len(s.subjectClaims) == 0 {
		s.subjectClaims = []string{"sub"}
	}
	s.tenantClaims = in.TenantClaims
	if len(s.tenantClaims) == 0 {
		s.tenantClaims = []string{"tenant", "tenant_id"}
	}
	if s.logger == nil {
		s.logger = stdLogger{}
	}
	if in.Disabled && !dev {
		s.logger.Error("Sentomaru DESABILITADO fora de development (disabledAcknowledged=true): toda operação protegida roda sem verificação.")
	}
	return s, nil
}

func (s *settings) enabled() bool { return !s.Disabled }

// scopedPath is `/v1/{org}/{app}/{env}/{endpoint}`.
func (s *settings) scopedPath(endpoint string) string {
	return "/v1/" + url.PathEscape(s.Org) + "/" + url.PathEscape(s.App) + "/" + url.PathEscape(s.Env) + "/" + endpoint
}

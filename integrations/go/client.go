package sentomaru

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"time"
)

const maxResponseBytes = 1024 * 1024

var (
	uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	nilUUID     = "00000000-0000-0000-0000-000000000000"
)

func isUUID(v any) bool {
	s, ok := v.(string)
	return ok && uuidPattern.MatchString(s) && s != nilUUID
}

func isText(v any) bool {
	s, ok := v.(string)
	return ok && trimmed(s) != ""
}

// Result is a call to the private Sentomaru service. A failure carries the status and a stable code; the client never
// turns an outage into a permission (no fabricated allow).
type Result[T any] struct {
	OK                bool
	Status            int
	Code              string
	AttestationReason string
	RetryAfterSeconds int
	Value             T
}

func okResult[T any](v T, status int) Result[T] { return Result[T]{OK: true, Status: status, Value: v} }

func failResult[T any](status int, code, reason string, retryAfter int) Result[T] {
	return Result[T]{Status: status, Code: code, AttestationReason: reason, RetryAfterSeconds: retryAfter}
}

// Evaluation is the answer of POST evaluations. CompletionReceipt is an opaque field handed on to the consumer: it is
// neither read nor validated here, and nothing in this package trusts it.
type Evaluation struct {
	ProofStatus       string
	PolicyStatus      string
	RecommendedAction string
	PolicySource      string
	InstallationID    string
	ChallengeKind     string
	ReasonCodes       []string
	// OperationID is nil when the answer carries none. FirstAdmission is nil when absent or not a boolean.
	OperationID       *string
	FirstAdmission    *bool
	CompletionReceipt any
}

// EvaluationRequest is the body of POST evaluations.
type EvaluationRequest struct {
	Operation                string            `json:"operation"`
	Request                  *ForwardedMessage `json:"request"`
	Context                  CallerJSON        `json:"context"`
	ExternalTokenBindingHash string            `json:"externalTokenBindingHash,omitempty"`
}

// CallerJSON is the caller context in the evaluation body.
type CallerJSON struct {
	Subject string `json:"subject"`
	Tenant  string `json:"tenant"`
}

// Envelope is the body of the enrollment and renewal calls: only the forwarded request.
type Envelope struct {
	Request *ForwardedMessage `json:"request"`
}

// ChallengeRequest is the body of POST challenges.
type ChallengeRequest struct {
	Subject      string `json:"subject"`
	Tenant       string `json:"tenant"`
	PublicKeyPEM string `json:"publicKeyPem,omitempty"`
}

// Client is the private Sentomaru service. WithClient injects a fake one in tests.
type Client interface {
	Evaluate(ctx context.Context, req EvaluationRequest) Result[*Evaluation]
	IssueChallenge(ctx context.Context, req ChallengeRequest) Result[map[string]any]
	CompleteEnrollment(ctx context.Context, env Envelope) Result[map[string]any]
	RenewSession(ctx context.Context, env Envelope) Result[map[string]any]
	ReleaseOperation(ctx context.Context, installationID, operationID string) Result[bool]
}

var statusCodes = map[int]string{
	400: "request-format", 401: "workload-required", 403: "workload-scope", 404: "route-format", 409: "replay",
	422: "hardware-not-proven", 429: "rate-limited", 503: "store-unavailable",
}

// parseRetryAfter reads Retry-After as seconds (delta or HTTP date), 1..86400; 0 when absent, past or unreadable.
func parseRetryAfter(value string, now time.Time) int {
	text := trimmed(value)
	if text == "" {
		return 0
	}
	var seconds float64
	if n, err := strconv.ParseUint(text, 10, 64); err == nil {
		seconds = float64(n)
	} else if t, err := http.ParseTime(text); err == nil {
		seconds = t.Sub(now).Seconds()
	} else {
		return 0
	}
	if !(seconds >= 0) {
		return 0
	}
	return int(math.Min(86400, math.Max(1, math.Ceil(seconds))))
}

type shape struct {
	fields []string
	valid  func(map[string]any) bool
}

var shapes = map[string]shape{
	"challenge": {
		fields: []string{"challengeId", "challenge", "attestationChallenge", "expiresAt"},
		valid: func(v map[string]any) bool {
			return isText(v["challenge"]) || isText(v["attestationChallenge"]) || isUUID(v["challengeId"])
		},
	},
	"enrollment": {
		fields: []string{"installationId", "sessionId", "keyId", "subject", "tenant", "hardwareStatus", "attestationStatus", "attestationReason", "hardwareLevel"},
		valid: func(v map[string]any) bool {
			st, _ := v["attestationStatus"].(string)
			return isUUID(v["installationId"]) && isUUID(v["sessionId"]) && isUUID(v["keyId"]) && isText(v["hardwareStatus"]) &&
				(st == "notEvaluated" || st == "verified" || st == "untrusted")
		},
	},
	"renewal": {
		fields: []string{"installationId", "keyId", "sessionId", "expiresAt", "ttlSeconds", "chainExpiresAt"},
		valid: func(v map[string]any) bool {
			ttl, ok := v["ttlSeconds"].(float64)
			return isUUID(v["installationId"]) && isUUID(v["keyId"]) && isUUID(v["sessionId"]) && ok &&
				ttl == math.Trunc(ttl) && ttl >= 1 && ttl <= 86400
		},
	},
}

type httpClient struct {
	s    *settings
	http *http.Client
	log  Logger
}

// newHTTPClient builds the real client. Redirects are always refused: the workload token never follows a Location.
func newHTTPClient(s *settings) *httpClient {
	var c http.Client
	if s.HTTPClient != nil {
		c = *s.HTTPClient
	}
	c.Timeout = 0 // the per-call context carries the deadline
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &httpClient{s: s, http: &c, log: s.logger}
}

type transient struct{ cause string }

func (t *transient) Error() string { return t.cause }

// do sends one call. A 3xx answer is treated as a failure (the redirect is not followed).
func (c *httpClient) do(ctx context.Context, method, endpoint string, payload any, timeout time.Duration) (*http.Response, context.CancelFunc, error) {
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return nil, nil, err
		}
		body = bytes.NewReader(raw)
	}
	target := c.s.baseURL.Scheme + "://" + c.s.baseURL.Host + c.s.scopedPath(endpoint)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		cancel()
		return nil, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.s.WorkloadToken)
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		cancel()
		return nil, nil, &transient{cause: errorKind(err)}
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		resp.Body.Close()
		cancel()
		return nil, nil, &transient{cause: "redirect refused"}
	}
	return resp, cancel, nil
}

// errorKind names an error without its text: a URL or a token must not reach a log through it.
func errorKind(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	}
	return "network error"
}

func readBounded(resp *http.Response) ([]byte, error) {
	if resp.ContentLength > maxResponseBytes {
		return nil, errors.New("response too large")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, &transient{cause: errorKind(err)}
	}
	if len(raw) > maxResponseBytes {
		return nil, errors.New("response too large")
	}
	return raw, nil
}

func decodeObject(raw []byte) (map[string]any, bool) {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, false
	}
	m, ok := v.(map[string]any)
	return m, ok
}

func errorOf[T any](resp *http.Response) Result[T] {
	code, reason := "", ""
	if raw, err := readBounded(resp); err == nil {
		if m, ok := decodeObject(raw); ok && isText(m["code"]) {
			code = m["code"].(string)
			reason, _ = m["attestationReason"].(string)
		}
	}
	if code == "" {
		code = statusCodes[resp.StatusCode]
	}
	if code == "" {
		code = "internal-error"
	}
	return failResult[T](resp.StatusCode, code, reason, parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()))
}

// call runs one call; any error becomes a typed failure (transient 503, unexpected 500), never an allow.
func call[T any](ctx context.Context, c *httpClient, what, endpoint, method string, payload any, timeout time.Duration, onSuccess func([]byte, int) Result[T]) Result[T] {
	resp, cancel, err := c.do(ctx, method, endpoint, payload, timeout)
	if err != nil {
		var t *transient
		if errors.As(err, &t) {
			c.log.Warn("Sentomaru indisponível em " + what + ": " + t.cause)
			return failResult[T](503, "store-unavailable", "", 0)
		}
		c.log.Error("Erro inesperado em " + what)
		return failResult[T](500, "internal-error", "", 0)
	}
	defer cancel()
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		raw, err := readBounded(resp)
		if err != nil {
			var t *transient
			if errors.As(err, &t) {
				c.log.Warn("Sentomaru indisponível em " + what + ": " + t.cause)
				return failResult[T](503, "store-unavailable", "", 0)
			}
			c.log.Error("Erro inesperado em " + what)
			return failResult[T](500, "internal-error", "", 0)
		}
		return onSuccess(raw, resp.StatusCode)
	}
	return errorOf[T](resp)
}

func (c *httpClient) shaped(name, what string) func([]byte, int) Result[map[string]any] {
	return func(raw []byte, status int) Result[map[string]any] {
		m, ok := decodeObject(raw)
		if !ok || !shapes[name].valid(m) {
			c.log.Error("Resposta inválida do Sentomaru em " + what + " (campos ausentes ou fora do contrato).")
			return failResult[map[string]any](502, "invalid-response", "", 0)
		}
		out := map[string]any{}
		for _, f := range shapes[name].fields {
			if v, present := m[f]; present {
				out[f] = v
			}
		}
		return okResult(out, status)
	}
}

func parseEvaluation(m map[string]any) *Evaluation {
	e := &Evaluation{
		ProofStatus:       m["proofStatus"].(string),
		PolicyStatus:      m["policyStatus"].(string),
		RecommendedAction: m["recommendedAction"].(string),
		CompletionReceipt: m["completionReceipt"],
	}
	e.PolicySource, _ = m["policySource"].(string)
	e.InstallationID, _ = m["installationId"].(string)
	e.ChallengeKind, _ = m["challengeKind"].(string)
	if s, ok := m["operationId"].(string); ok {
		e.OperationID = &s
	}
	if b, ok := m["firstAdmission"].(bool); ok {
		e.FirstAdmission = &b
	}
	if list, ok := m["reasonCodes"].([]any); ok {
		for _, item := range list {
			if s, ok := item.(string); ok {
				e.ReasonCodes = append(e.ReasonCodes, s)
			}
		}
	}
	return e
}

func (c *httpClient) Evaluate(ctx context.Context, req EvaluationRequest) Result[*Evaluation] {
	return call(ctx, c, "evaluations", "evaluations", http.MethodPost, req, c.s.Timeout, func(raw []byte, status int) Result[*Evaluation] {
		m, ok := decodeObject(raw)
		if !ok || !isText(m["proofStatus"]) || !isText(m["policyStatus"]) || !isText(m["recommendedAction"]) {
			return failResult[*Evaluation](500, "internal-error", "", 0)
		}
		return okResult(parseEvaluation(m), status)
	})
}

func (c *httpClient) IssueChallenge(ctx context.Context, req ChallengeRequest) Result[map[string]any] {
	return call(ctx, c, "challenges", "challenges", http.MethodPost, req, c.s.Timeout, c.shaped("challenge", "challenges"))
}

func (c *httpClient) CompleteEnrollment(ctx context.Context, env Envelope) Result[map[string]any] {
	return call(ctx, c, "installations", "installations", http.MethodPost, env, c.s.enrollmentTimeout, c.shaped("enrollment", "installations"))
}

func (c *httpClient) RenewSession(ctx context.Context, env Envelope) Result[map[string]any] {
	return call(ctx, c, "sessions", "sessions", http.MethodPost, env, c.s.Timeout, c.shaped("renewal", "sessions"))
}

func (c *httpClient) ReleaseOperation(ctx context.Context, installationID, operationID string) Result[bool] {
	endpoint := "installations/" + url.PathEscape(installationID) + "/operations/" + url.PathEscape(operationID) + "/release"
	return call(ctx, c, "operations/release", endpoint, http.MethodPost, nil, c.s.Timeout, func(_ []byte, status int) Result[bool] {
		return okResult(true, status)
	})
}

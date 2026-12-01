package sentomaru

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// The shared data live at the repository root; the module is two levels down.
const (
	serverAdapterVectors = "../../contracts/sdk/server-adapter-vectors-v1.json"
	sdkVectors           = "../../verification/sdk/vectors/sdk-vectors-v1.json"
)

func mustReadJSON(file string) map[string]any {
	raw, err := os.ReadFile(filepath.FromSlash(file))
	if err != nil {
		panic(fmt.Sprintf("lendo %s: %v", file, err))
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		panic(fmt.Sprintf("JSON de %s: %v", file, err))
	}
	return out
}

func readJSON(t testing.TB, file string) map[string]any {
	t.Helper()
	return mustReadJSON(file)
}

// recordingLogger keeps every line: tests assert what was and what was NEVER logged.
type recordingLogger struct {
	mu    sync.Mutex
	lines []string
}

func (l *recordingLogger) add(level, m string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, level+": "+m)
}
func (l *recordingLogger) Info(m string)  { l.add("info", m) }
func (l *recordingLogger) Warn(m string)  { l.add("warn", m) }
func (l *recordingLogger) Error(m string) { l.add("error", m) }
func (l *recordingLogger) text() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

// fakeClient answers the evaluation from a script and records every call.
type fakeClient struct {
	mu       sync.Mutex
	calls    []EvaluationRequest
	released []string
	evaluate func(EvaluationRequest) Result[*Evaluation]
	enroll   func(Envelope) Result[map[string]any]
	renew    func(Envelope) Result[map[string]any]
	chal     func(ChallengeRequest) Result[map[string]any]
}

func (f *fakeClient) Evaluate(_ context.Context, r EvaluationRequest) Result[*Evaluation] {
	f.mu.Lock()
	f.calls = append(f.calls, r)
	f.mu.Unlock()
	if f.evaluate == nil {
		panic("evaluate must not be called")
	}
	return f.evaluate(r)
}
func (f *fakeClient) IssueChallenge(_ context.Context, r ChallengeRequest) Result[map[string]any] {
	return f.chal(r)
}
func (f *fakeClient) CompleteEnrollment(_ context.Context, e Envelope) Result[map[string]any] {
	return f.enroll(e)
}
func (f *fakeClient) RenewSession(_ context.Context, e Envelope) Result[map[string]any] {
	return f.renew(e)
}
func (f *fakeClient) ReleaseOperation(_ context.Context, installation, operation string) Result[bool] {
	f.mu.Lock()
	f.released = append(f.released, installation+"/"+operation)
	f.mu.Unlock()
	return okResult(true, 200)
}

func allowEvaluation() *Evaluation {
	return &Evaluation{ProofStatus: "valid", PolicyStatus: "evaluated", RecommendedAction: "allow", InstallationID: "6f1c2d3e-0000-4000-8000-000000000001"}
}

func allowClient() *fakeClient {
	return &fakeClient{evaluate: func(EvaluationRequest) Result[*Evaluation] { return okResult(allowEvaluation(), 200) }}
}

// baseConfig is the "base" of the shared vectors as a Config.
func baseConfig(t testing.TB) Config {
	t.Helper()
	b := readJSON(t, serverAdapterVectors)["base"].(map[string]any)
	return Config{
		PublicBaseURL: b["publicBaseUrl"].(string), BaseAddress: b["baseAddress"].(string),
		Org: b["org"].(string), App: b["app"].(string), Env: b["env"].(string), WorkloadToken: b["workloadToken"].(string),
		Logger: &recordingLogger{},
	}
}

func devConfig(t testing.TB) Config {
	c := baseConfig(t)
	c.Environment = EnvironmentDevelopment
	return c
}

func strOf(v any) string {
	s, _ := v.(string)
	return s
}

// applyOverrides maps the neutral vector fields (camelCase) onto the Go Config.
func applyOverrides(c *Config, o map[string]any) {
	for k, v := range o {
		switch k {
		case "environment":
			c.Environment = strOf(v)
		case "enabled":
			c.Disabled = v == false
		case "disabledAcknowledged":
			c.DisabledAcknowledged = v == true
		case "failOpen":
			c.FailOpen = v == true
		case "allowAnonymousContext":
			c.AllowAnonymousContext = v == true
		case "baseAddress":
			c.BaseAddress = strOf(v)
		case "publicBaseUrl":
			c.PublicBaseURL = strOf(v)
		case "knownProxies":
			c.KnownProxies = nil
			for _, p := range v.([]any) {
				c.KnownProxies = append(c.KnownProxies, p.(string))
			}
		case "org":
			c.Org = strOf(v)
		case "app":
			c.App = strOf(v)
		case "env":
			c.Env = strOf(v)
		case "workloadToken":
			c.WorkloadToken = strOf(v)
		case "timeoutMs":
			c.Timeout = msToDuration(v.(float64))
		case "enrollmentTimeoutMs":
			c.EnrollmentTimeout = msToDuration(v.(float64))
		case "tokenBindingIdpIssuer":
			c.TokenBindingIDPIssuer = strOf(v)
		case "challengeHandler", "bypassValidation":
			// handled by the caller
		default:
			panic("campo de vetor desconhecido: " + k)
		}
	}
}

// msToDuration: in Go zero means "default", so a zero of the neutral vector ("not positive") becomes a negative duration.
func msToDuration(ms float64) time.Duration {
	if ms <= 0 {
		return -time.Millisecond
	}
	return time.Duration(ms * float64(time.Millisecond))
}

type reqSpec struct {
	method    string
	target    string
	proof     string
	bodyBytes int
	headers   [][2]string
	host      string
	remote    string
	tls       bool
}

func newRequestSpec() reqSpec {
	return reqSpec{method: "POST", target: "/api/ops", proof: "both", bodyBytes: 1}
}

func (r reqSpec) build() *Request {
	var h []Header
	if r.host != "" {
		h = append(h, Header{"Host", r.host})
	}
	switch r.proof {
	case "both", "input":
		h = append(h, Header{"Signature-Input", `sig1=("@method");created=1`})
	}
	switch r.proof {
	case "both", "signature":
		h = append(h, Header{"Signature", "sig1=:AAAA:"})
	}
	if r.proof == "blank" {
		h = append(h, Header{"Signature-Input", " "}, Header{"Signature", ""})
	}
	h = append(h, Header{"Content-Type", "application/json"}, Header{"Authorization", "Bearer user-secret-token"}, Header{"Cookie", "session=secret"})
	for _, p := range r.headers {
		h = append(h, Header{p[0], p[1]})
	}
	body := make([]byte, r.bodyBytes)
	for i := range body {
		body[i] = 'x'
	}
	return &Request{Method: r.method, Target: r.target, Headers: h, Body: body, RemoteAddr: r.remote, TLS: r.tls}
}

// engineFor builds the decision engine over a validated config and a fake client.
func engineFor(t testing.TB, cfg Config, c Client) *engine {
	t.Helper()
	s, err := normalize(cfg)
	if err != nil {
		t.Fatalf("configuração: %v", err)
	}
	return &engine{s: s, client: c, notices: newNotices()}
}

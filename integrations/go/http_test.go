package sentomaru

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type reader struct{ io.Reader }

func newVerifier(t *testing.T, c Client, mutate func(*Config)) (*Verifier, *recordingLogger) {
	logger := &recordingLogger{}
	cfg := baseConfig(t)
	cfg.Logger = logger
	cfg.PrincipalFunc = func(*http.Request) Principal { return Principal{"sub": "user-1", "tenant": "tenant-1"} }
	if mutate != nil {
		mutate(&cfg)
	}
	v, err := New(cfg, WithClient(c))
	if err != nil {
		t.Fatal(err)
	}
	return v, logger
}

func signed(r *http.Request) {
	r.Header.Set("Signature-Input", `sig1=("@method");created=1`)
	r.Header.Set("Signature", "sig1=:AAAA:")
}

func TestMiddleware_RawTargetBodyAndHandlerSeesTheSameBytes(t *testing.T) {
	fake := allowClient()
	v, _ := newVerifier(t, fake, nil)
	var handlerBody []byte
	srv := httptest.NewServer(v.Protect(Route{Operation: "submit"})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlerBody, _ = io.ReadAll(r.Body)
		if d, ok := DecisionFromContext(r.Context()); !ok || d.Reason != "verified" {
			t.Errorf("decisão no contexto: %+v %v", d, ok)
		}
		w.WriteHeader(http.StatusCreated)
	})))
	defer srv.Close()

	body := []byte("{\"nome\":\"São João 🐝\"}\x00\xff")
	req, _ := http.NewRequest("POST", srv.URL+"/api/a%2Fb%25c%20d?x=%7e&y=1", bytes.NewReader(body))
	signed(req)
	req.Header.Set("Authorization", "Bearer user-secret-token")
	req.Header.Add("X-Sentomaru-Org", "o1")
	req.Header.Add("X-Sentomaru-Org", "o2")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if !bytes.Equal(handlerBody, body) {
		t.Fatal("o controller recebe os mesmos bytes")
	}
	c := fake.calls[0]
	if c.Request.URI != "https://consumer.example/api/a%2Fb%25c%20d?x=%7e&y=1" {
		t.Fatalf("@target-uri: %s", c.Request.URI)
	}
	if got := c.Request.Headers["x-sentomaru-org"]; len(got) != 2 {
		t.Fatalf("duplicata: %v", got)
	}
	if _, ok := c.Request.Headers["authorization"]; ok {
		t.Fatal("authorization saiu")
	}
}

// #507: x-sentomaru-location reaches the evaluation byte for byte (present, absent, malformed) and never the log.
func TestMiddleware_LocationHeaderIsForwardedUnchangedAndNeverLogged(t *testing.T) {
	fake := allowClient()
	v, logger := newVerifier(t, fake, nil)
	srv := httptest.NewServer(v.Protect(Route{Operation: "submit"})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))
	defer srv.Close()
	declared := `{"latitude": -23.5505,"longitude":-46.6333 , "accuracy":12.0}`
	malformed := "nao-e-json;;"
	for _, value := range []string{declared, "", malformed} {
		req, _ := http.NewRequest("POST", srv.URL+"/api/ops", bytes.NewReader([]byte(`{"v":1}`)))
		signed(req)
		if value != "" {
			req.Header.Set("X-Sentomaru-Location", value)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	if len(fake.calls) != 3 {
		t.Fatalf("calls: %d", len(fake.calls))
	}
	if got := fake.calls[0].Request.Headers["x-sentomaru-location"]; len(got) != 1 || got[0] != declared {
		t.Fatalf("present: %q", got)
	}
	if _, ok := fake.calls[1].Request.Headers["x-sentomaru-location"]; ok {
		t.Fatal("absent: the adapter must not invent the header")
	}
	if got := fake.calls[2].Request.Headers["x-sentomaru-location"]; len(got) != 1 || got[0] != malformed {
		t.Fatalf("malformed passes unchanged: %q", got)
	}
	if text := logger.text(); strings.Contains(text, "-23.5505") || strings.Contains(text, "nao-e-json") {
		t.Fatal("the coordinate must never be logged")
	}
}

func TestMiddleware_RefusalsAreJSONWithTheDecisionStatus(t *testing.T) {
	v, _ := newVerifier(t, allowClient(), nil)
	called := false
	srv := httptest.NewServer(v.Protect(Route{Operation: "submit"})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })))
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/x", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode != 401 || out["code"] != "proof-required" || called || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("%d %v called=%v", resp.StatusCode, out, called)
	}
}

func TestMiddleware_BodyOverTheLimitIs413WithoutCallingSentomaru(t *testing.T) {
	fake := allowClient()
	v, _ := newVerifier(t, fake, nil)
	called := false
	srv := httptest.NewServer(v.Protect(Route{Operation: "submit"})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })))
	defer srv.Close()
	big := bytes.Repeat([]byte("a"), MaxBodyBytes+1)
	for name, body := range map[string]io.Reader{"content-length": bytes.NewReader(big), "chunked": reader{bytes.NewReader(big)}} {
		req, _ := http.NewRequest("POST", srv.URL+"/x", body)
		signed(req)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		resp.Body.Close()
		if resp.StatusCode != 413 {
			t.Fatalf("%s: status %d", name, resp.StatusCode)
		}
	}
	// exactly the limit still goes through
	req, _ := http.NewRequest("POST", srv.URL+"/x", reader{bytes.NewReader(big[:MaxBodyBytes])})
	signed(req)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || !called || len(fake.calls) != 1 {
		t.Fatalf("no limite: %d called=%v calls=%d", resp.StatusCode, called, len(fake.calls))
	}
}

func TestMiddleware_SentomaruOutageIs503AndNeverAnAllow(t *testing.T) {
	mock := newMock(t, func(w http.ResponseWriter, r *http.Request) {})
	base := mock.URL
	mock.Close()
	logger := &recordingLogger{}
	cfg := devConfig(t)
	cfg.BaseAddress, cfg.Logger = base, logger
	cfg.PrincipalFunc = func(*http.Request) Principal { return Principal{"sub": "u", "tenant": "t"} }
	v, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	called := false
	srv := httptest.NewServer(v.Protect(Route{Operation: "submit"})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })))
	defer srv.Close()
	req, _ := http.NewRequest("POST", srv.URL+"/x", strings.NewReader("{}"))
	signed(req)
	resp, _ := http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != 503 || called {
		t.Fatalf("%d called=%v", resp.StatusCode, called)
	}
}

func TestMiddleware_EndToEndWithARealHTTPSentomaruMock(t *testing.T) {
	mock := newMock(t, func(w http.ResponseWriter, r *http.Request) {
		jsonReply(w, 200, `{"proofStatus":"valid","policyStatus":"evaluated","recommendedAction":"deny","reasonCodes":["device-compromised"],"installationId":"`+uid1+`"}`)
	})
	cfg := devConfig(t)
	cfg.BaseAddress = mock.URL
	cfg.Logger = &recordingLogger{}
	cfg.PrincipalFunc = func(*http.Request) Principal { return Principal{"sub": "u", "tenant": "t"} }
	v, _ := New(cfg)
	srv := httptest.NewServer(v.Protect(Route{Operation: "submit"})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("não devia rodar") })))
	defer srv.Close()
	req, _ := http.NewRequest("POST", srv.URL+"/x", strings.NewReader("{}"))
	signed(req)
	resp, _ := http.DefaultClient.Do(req)
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	resp.Body.Close()
	if resp.StatusCode != 403 || out["code"] != "device-compromised" {
		t.Fatalf("%d %v", resp.StatusCode, out)
	}
}

func TestMiddleware_PrincipalFromContext(t *testing.T) {
	logger := &recordingLogger{}
	cfg := baseConfig(t)
	cfg.Logger = logger
	fake := allowClient()
	v, err := New(cfg, WithClient(fake))
	if err != nil {
		t.Fatal(err)
	}
	auth := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(WithPrincipal(r.Context(), Principal{"sub": "user-1", "tenant": "tenant-1"})))
		})
	}
	h := auth(v.Protect(Route{Operation: "submit"})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})))
	rec := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/x", strings.NewReader("{}"))
	signed(r)
	h.ServeHTTP(rec, r)
	if rec.Code != 200 || fake.calls[0].Context.Subject != "user-1" {
		t.Fatalf("%d %+v", rec.Code, fake.calls)
	}
	// without any principal the route answers 403
	rec = httptest.NewRecorder()
	r = httptest.NewRequest("POST", "/x", strings.NewReader("{}"))
	signed(r)
	v.Protect(Route{Operation: "submit"})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(rec, r)
	if rec.Code != 403 {
		t.Fatalf("%d", rec.Code)
	}
}

func replayClient(first bool) *fakeClient {
	f := allowClient()
	f.evaluate = func(EvaluationRequest) Result[*Evaluation] {
		e := allowEvaluation()
		op := "op-1"
		e.OperationID, e.FirstAdmission = &op, &first
		return okResult(e, 200)
	}
	return f
}

func TestMiddleware_OperationIdIsReleasedAfterA5xx(t *testing.T) {
	for name, handler := range map[string]http.HandlerFunc{
		"5xx":   func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(502) },
		"panic": func(w http.ResponseWriter, r *http.Request) { panic(http.ErrAbortHandler) },
	} {
		t.Run(name, func(t *testing.T) {
			fake := replayClient(true)
			v, _ := newVerifier(t, fake, nil)
			done := make(chan struct{}, 1)
			v.releaseDone = func() { done <- struct{}{} }
			srv := httptest.NewServer(v.Protect(Route{Operation: "submit"})(handler))
			defer srv.Close()
			req, _ := http.NewRequest("POST", srv.URL+"/x", strings.NewReader("{}"))
			signed(req)
			if resp, err := http.DefaultClient.Do(req); err == nil {
				resp.Body.Close()
			}
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("o id não foi liberado")
			}
			if len(fake.released) != 1 || fake.released[0] != uid1+"/op-1" {
				t.Fatalf("%v", fake.released)
			}
		})
	}
}

func TestMiddleware_OperationIdIsKeptOnSuccessAndOnReplay(t *testing.T) {
	for name, tc := range map[string]struct {
		first  bool
		status int
		expect int
	}{"ok first": {true, 200, 200}, "ok but replayed": {false, 200, 409}} {
		t.Run(name, func(t *testing.T) {
			fake := replayClient(tc.first)
			v, _ := newVerifier(t, fake, nil)
			done := make(chan struct{}, 1)
			v.releaseDone = func() { done <- struct{}{} }
			rec := httptest.NewRecorder()
			r := httptest.NewRequest("POST", "/x", strings.NewReader("{}"))
			signed(r)
			v.Protect(Route{Operation: "submit"})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(tc.status) })).ServeHTTP(rec, r)
			if rec.Code != tc.expect {
				t.Fatalf("status %d", rec.Code)
			}
			select {
			case <-done:
				t.Fatal("não liberar")
			case <-time.After(150 * time.Millisecond):
			}
		})
	}
}

func TestMiddleware_DisabledAndObserveRoutes(t *testing.T) {
	v, _ := newVerifier(t, allowClient(), nil)
	rec := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/x", strings.NewReader("{}")) // no proof at all
	var reason string
	v.Protect(Route{Operation: "submit", AssuranceLevel: AssuranceObserve})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d, _ := DecisionFromContext(r.Context())
		reason = d.Reason
	})).ServeHTTP(rec, r)
	if rec.Code != 200 || reason != "observe" {
		t.Fatalf("%d %q", rec.Code, reason)
	}
}

func TestReadRequest(t *testing.T) {
	r := httptest.NewRequest("POST", "/a%2Fb?x=1", strings.NewReader("hi"))
	r.Host = "api.example.com"
	r.Header.Add("Signature", "s")
	got := ReadRequest(r)
	if got.Target != "/a%2Fb?x=1" || string(got.Body) != "hi" || got.Headers[0] != (Header{"host", "api.example.com"}) {
		t.Fatalf("%+v", got)
	}
	if b, _ := io.ReadAll(r.Body); string(b) != "hi" {
		t.Fatal("o corpo volta ao handler")
	}
	empty := ReadRequest(httptest.NewRequest("GET", "/", nil))
	if empty.Body == nil || len(empty.Body) != 0 {
		t.Fatal("sem corpo é vazio, não 'não capturado'")
	}
}

var _ = context.Background

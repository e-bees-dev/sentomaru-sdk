package sentomaru

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	uid1 = "6f1c2d3e-0000-4000-8000-000000000001"
	uid2 = "6f1c2d3e-0000-4000-8000-000000000002"
	uid3 = "6f1c2d3e-0000-4000-8000-000000000003"
)

// sentomaruMock is a scripted private Sentomaru service.
type sentomaruMock struct {
	*httptest.Server
	hits    atomic.Int32
	last    atomic.Value // *http.Request headers + path
	lastRaw atomic.Value // body
}

type seen struct {
	Path   string
	Header http.Header
}

func newMock(t *testing.T, handler func(w http.ResponseWriter, r *http.Request)) *sentomaruMock {
	m := &sentomaruMock{}
	m.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.hits.Add(1)
		raw, _ := io.ReadAll(r.Body)
		m.last.Store(seen{Path: r.URL.EscapedPath(), Header: r.Header.Clone()})
		m.lastRaw.Store(raw)
		handler(w, r)
	}))
	t.Cleanup(m.Close)
	return m
}

func clientFor(t *testing.T, base string, mutate func(*Config)) (*httpClient, *recordingLogger) {
	logger := &recordingLogger{}
	cfg := devConfig(t)
	cfg.BaseAddress = base
	cfg.Logger = logger
	if mutate != nil {
		mutate(&cfg)
	}
	s, err := normalize(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return newHTTPClient(s), logger
}

func jsonReply(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func TestClient_EvaluateSendsScopedPathBearerAndBody(t *testing.T) {
	m := newMock(t, func(w http.ResponseWriter, r *http.Request) {
		jsonReply(w, 200, `{"proofStatus":"valid","policyStatus":"evaluated","recommendedAction":"allow","installationId":"`+uid1+`","operationId":"op-1","firstAdmission":true,"completionReceipt":{"k":1}}`)
	})
	c, _ := clientFor(t, m.URL, nil)
	res := c.Evaluate(context.Background(), EvaluationRequest{Operation: "submit", Request: &ForwardedMessage{Method: "POST", URI: "https://consumer.example/a", Headers: map[string][]string{}, Body: ""}, Context: CallerJSON{Subject: "u", Tenant: "t"}})
	if !res.OK || res.Value.RecommendedAction != "allow" || *res.Value.OperationID != "op-1" || !*res.Value.FirstAdmission || res.Value.CompletionReceipt == nil {
		t.Fatalf("%+v", res)
	}
	got := m.last.Load().(seen)
	if got.Path != "/v1/org-a/app-a/hml/evaluations" || got.Header.Get("Authorization") != "Bearer synthetic-workload-token-for-tests" ||
		got.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("%+v", got)
	}
	var sent map[string]any
	_ = json.Unmarshal(m.lastRaw.Load().([]byte), &sent)
	if sent["operation"] != "submit" || sent["context"].(map[string]any)["subject"] != "u" || sent["request"].(map[string]any)["uri"] != "https://consumer.example/a" {
		t.Fatalf("%v", sent)
	}
	if _, ok := sent["externalTokenBindingHash"]; ok {
		t.Fatal("sem hash o campo não vai")
	}
}

func TestClient_RedirectIsRefusedAndTheTokenNeverFollows(t *testing.T) {
	target := newMock(t, func(w http.ResponseWriter, r *http.Request) { jsonReply(w, 200, `{}`) })
	m := newMock(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/steal", http.StatusTemporaryRedirect)
	})
	c, _ := clientFor(t, m.URL, nil)
	res := c.Evaluate(context.Background(), EvaluationRequest{Operation: "submit"})
	if res.OK || res.Status != 503 || target.hits.Load() != 0 {
		t.Fatalf("%+v hits=%d", res, target.hits.Load())
	}
}

func TestClient_FailureMapping(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		header string
		code   string
		reason string
		retry  int
	}{
		{"server code", 403, `{"code":"installation-suspended"}`, "", "installation-suspended", "", 0},
		{"attestation reason", 422, `{"code":"hardware-not-proven","attestationReason":"chain-untrusted"}`, "", "hardware-not-proven", "chain-untrusted", 0},
		{"status default 401", 401, ``, "", "workload-required", "", 0},
		{"status default 503", 503, `not json`, "", "store-unavailable", "", 0},
		{"unknown status", 418, ``, "", "internal-error", "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newMock(t, func(w http.ResponseWriter, r *http.Request) {
				if tc.header != "" {
					w.Header().Set("Retry-After", tc.header)
				}
				jsonReply(w, tc.status, tc.body)
			})
			c, _ := clientFor(t, m.URL, nil)
			res := c.Evaluate(context.Background(), EvaluationRequest{Operation: "submit"})
			if res.OK || res.Status != tc.status || res.Code != tc.code || res.AttestationReason != tc.reason || res.RetryAfterSeconds != tc.retry {
				t.Fatalf("%+v", res)
			}
		})
	}
}

func TestClient_RetryAfterHeader(t *testing.T) {
	m := newMock(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "7")
		jsonReply(w, 429, `{"code":"rate-limited"}`)
	})
	c, _ := clientFor(t, m.URL, nil)
	if res := c.Evaluate(context.Background(), EvaluationRequest{Operation: "submit"}); res.RetryAfterSeconds != 7 {
		t.Fatalf("%+v", res)
	}
}

func TestClient_ParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	for in, want := range map[string]int{
		"": 0, "0": 1, "5": 5, "999999": 86400, "abc": 0, "-3": 0,
		now.Add(90 * time.Second).UTC().Format(http.TimeFormat): 90,
		now.Add(-time.Hour).UTC().Format(http.TimeFormat):       0,
	} {
		if got := parseRetryAfter(in, now); got != want {
			t.Errorf("%q: %d, esperava %d", in, got, want)
		}
	}
}

func TestClient_TimeoutIsA503NeverAnAllow(t *testing.T) {
	m := newMock(t, func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		jsonReply(w, 200, `{}`)
	})
	c, logger := clientFor(t, m.URL, func(c *Config) { c.Timeout = 50 * time.Millisecond })
	start := time.Now()
	res := c.Evaluate(context.Background(), EvaluationRequest{Operation: "submit"})
	if res.OK || res.Status != 503 || res.Code != "store-unavailable" || time.Since(start) > 250*time.Millisecond {
		t.Fatalf("%+v em %v", res, time.Since(start))
	}
	if strings.Contains(logger.text(), m.URL) || strings.Contains(logger.text(), "synthetic-workload-token") {
		t.Fatalf("o log não leva URL nem token: %s", logger.text())
	}
}

func TestClient_UnreachableServerIs503(t *testing.T) {
	m := newMock(t, func(w http.ResponseWriter, r *http.Request) {})
	base := m.URL
	m.Close()
	c, _ := clientFor(t, base, nil)
	if res := c.Evaluate(context.Background(), EvaluationRequest{Operation: "submit"}); res.OK || res.Status != 503 {
		t.Fatalf("%+v", res)
	}
}

func TestClient_InvalidSuccessBodies(t *testing.T) {
	for name, body := range map[string]string{
		"not json": `<html>`, "array": `[]`, "missing action": `{"proofStatus":"valid","policyStatus":"x"}`,
		"blank action": `{"proofStatus":"valid","policyStatus":"x","recommendedAction":" "}`,
	} {
		m := newMock(t, func(w http.ResponseWriter, r *http.Request) { jsonReply(w, 200, body) })
		c, _ := clientFor(t, m.URL, nil)
		if res := c.Evaluate(context.Background(), EvaluationRequest{Operation: "submit"}); res.OK || res.Status != 500 || res.Code != "internal-error" {
			t.Errorf("%s: %+v", name, res)
		}
	}
}

func TestClient_OversizedResponseIsNotAnAllow(t *testing.T) {
	m := newMock(t, func(w http.ResponseWriter, r *http.Request) {
		jsonReply(w, 200, `{"proofStatus":"valid","policyStatus":"x","recommendedAction":"allow","pad":"`+strings.Repeat("a", 2<<20)+`"}`)
	})
	c, _ := clientFor(t, m.URL, nil)
	if res := c.Evaluate(context.Background(), EvaluationRequest{Operation: "submit"}); res.OK {
		t.Fatalf("%+v", res)
	}
}

func TestClient_ShapesAndFieldPicking(t *testing.T) {
	enroll := `{"installationId":"` + uid1 + `","sessionId":"` + uid2 + `","keyId":"` + uid3 + `","hardwareStatus":"software","attestationStatus":"verified","leak":"x"}`
	renew := `{"installationId":"` + uid1 + `","keyId":"` + uid3 + `","sessionId":"` + uid2 + `","ttlSeconds":300,"expiresAt":"2026-12-01T00:00:00Z"}`
	m := newMock(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/installations"):
			jsonReply(w, 201, enroll)
		case strings.HasSuffix(r.URL.Path, "/sessions"):
			jsonReply(w, 200, renew)
		case strings.HasSuffix(r.URL.Path, "/challenges"):
			jsonReply(w, 201, `{"challenge":"abc","extra":1}`)
		}
	})
	c, _ := clientFor(t, m.URL, nil)
	e := c.CompleteEnrollment(context.Background(), Envelope{})
	if !e.OK || e.Status != 201 || e.Value["leak"] != nil || e.Value["installationId"] != uid1 {
		t.Fatalf("%+v", e)
	}
	if r := c.RenewSession(context.Background(), Envelope{}); !r.OK || r.Value["ttlSeconds"] != float64(300) {
		t.Fatalf("%+v", r)
	}
	if ch := c.IssueChallenge(context.Background(), ChallengeRequest{Subject: "u", Tenant: "t"}); !ch.OK || ch.Value["extra"] != nil {
		t.Fatalf("%+v", ch)
	}
	bad := newMock(t, func(w http.ResponseWriter, r *http.Request) {
		jsonReply(w, 201, `{"installationId":"00000000-0000-0000-0000-000000000000","sessionId":"`+uid2+`","keyId":"`+uid3+`","hardwareStatus":"x","attestationStatus":"verified"}`)
	})
	cb, _ := clientFor(t, bad.URL, nil)
	if r := cb.CompleteEnrollment(context.Background(), Envelope{}); r.OK || r.Status != 502 || r.Code != "invalid-response" {
		t.Fatalf("UUID nulo tem de ser inválido: %+v", r)
	}
}

func TestClient_EnrollmentUsesItsOwnTimeout(t *testing.T) {
	m := newMock(t, func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(150 * time.Millisecond)
		jsonReply(w, 500, `{}`)
	})
	c, _ := clientFor(t, m.URL, func(c *Config) { c.Timeout, c.EnrollmentTimeout = 50*time.Millisecond, 2*time.Second })
	if r := c.CompleteEnrollment(context.Background(), Envelope{}); r.Status != 500 {
		t.Fatalf("a inscrição espera mais que a avaliação: %+v", r)
	}
	if r := c.RenewSession(context.Background(), Envelope{}); r.Status != 503 {
		t.Fatalf("a renovação usa o tempo curto: %+v", r)
	}
}

func TestClient_ReleaseOperationEscapesTheSegments(t *testing.T) {
	m := newMock(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	c, _ := clientFor(t, m.URL, nil)
	if res := c.ReleaseOperation(context.Background(), uid1, "a/b c"); !res.OK {
		t.Fatalf("%+v", res)
	}
	if got := m.last.Load().(seen).Path; got != "/v1/org-a/app-a/hml/installations/"+uid1+"/operations/a%2Fb%20c/release" {
		t.Fatalf("a barra do id fica dentro do segmento: %s", got)
	}
}

func TestClient_CallerContextCancelledPropagates(t *testing.T) {
	m := newMock(t, func(w http.ResponseWriter, r *http.Request) { time.Sleep(200 * time.Millisecond) })
	c, _ := clientFor(t, m.URL, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if res := c.Evaluate(ctx, EvaluationRequest{Operation: "submit"}); res.OK {
		t.Fatal("cancelado não é allow")
	}
}

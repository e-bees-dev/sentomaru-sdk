package sentomaru

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestWebDeviceIDAndPseudonymizeRef(t *testing.T) {
	d1 := WebDeviceID("t1", "u1", "chrome")
	d2 := WebDeviceID("t1", "u1", "chrome")
	if d1 != d2 || !strings.HasPrefix(d1, "web-") || strings.Contains(d1, "u1") {
		t.Fatalf("unexpected WebDeviceID: %q", d1)
	}
	ref := PseudonymizeRef("secret", "session", "raw-sid")
	if len(ref) != 43 || strings.Contains(ref, "raw-sid") {
		t.Fatalf("unexpected PseudonymizeRef: %q", ref)
	}
}

func TestWebShieldClientFailOpenAndFailClosed(t *testing.T) {
	var seenContract string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenContract = r.Header.Get("Sentomaru-Web-Contract")
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	client := NewWebShieldClient(srv.URL, "ebees", "portal", "hml", "tok", true, map[string]string{"pix_transfer": "fail-closed"}, srv.Client())

	openRes := client.EvaluateWebPolicy(context.Background(), "web_session", nil)
	if openRes.RequiresStepUp || openRes.FailClosedTriggered || seenContract != "2" {
		t.Fatalf("unexpected fail-open result: %+v contract=%q", openRes, seenContract)
	}

	closedRes := client.EvaluateWebPolicy(context.Background(), "pix_transfer", nil)
	if !closedRes.RequiresStepUp || !closedRes.FailClosedTriggered {
		t.Fatalf("expected fail-closed step-up, got %+v", closedRes)
	}
}

func TestEvaluationAnswerShapeFollowsTheDotnetRule(t *testing.T) {
	advisory := `{"advisory":true,"mode":"shadow","recommendation":"challenge"}`
	enforced := `{"advisory":false,"mode":"enforce","recommendation":"challenge","challengeKind":"step_up","evaluatedAction":"challenge"}`
	run := func(body string, acceptEnforce bool, resilience map[string]string) WebPolicyOutcome {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(body))
		}))
		defer srv.Close()
		return NewWebShieldClient(srv.URL, "o", "a", "hml", "tok", acceptEnforce, resilience, srv.Client()).
			EvaluateWebPolicy(context.Background(), "pix_transfer", nil)
	}
	if o := run(advisory, false, nil); o.Outcome != "200" || o.RequiresStepUp {
		t.Fatalf("advisory: %+v", o)
	}
	if o := run(enforced, true, nil); o.Outcome != "enforced" || !o.RequiresStepUp || o.FailClosedTriggered {
		t.Fatalf("enforced v2: %+v", o)
	}
	// The enforced shape to a v1 call, a non-step_up kind, the old {enforced: true} field and incomplete bodies are not this contract.
	cases := []struct {
		body string
		v2   bool
	}{
		{enforced, false},
		{strings.Replace(enforced, "step_up", "presence_signature", 1), true},
		{`{"enforced":true}`, true},
		{`{}`, false},
		{`{"advisory":true,"mode":"shadow"}`, false},
		{`{"advisory":true,"mode":"shadow","recommendation":""}`, false},
	}
	for _, tc := range cases {
		o := run(tc.body, tc.v2, nil)
		if o.Outcome != "invalid_response" || o.StatusCode != http.StatusBadGateway || o.RequiresStepUp || o.Response != nil {
			t.Fatalf("%s: %+v", tc.body, o)
		}
	}
	closed := run(`{"enforced":true}`, false, map[string]string{"pix_transfer": "fail-closed"})
	if closed.Outcome != "invalid_response" || !closed.RequiresStepUp || !closed.FailClosedTriggered {
		t.Fatalf("fail-closed: %+v", closed)
	}
}

func TestReportWebLoginFraudSendsSubjectLabel(t *testing.T) {
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"decision":"Allow","riskScore":0}`))
	}))
	defer srv.Close()

	client := NewWebShieldClient(srv.URL, "ebees", "portal", "hml", "tok", false, nil, srv.Client())
	status, _, err := client.ReportWebLoginFraud(context.Background(), "uid-1", "alice@example.test", "web_login", "t1", "web")
	if err != nil || status != 200 || body["subjectLabel"] != "alice@example.test" {
		t.Fatalf("unexpected fraud result: status=%d err=%v body=%v", status, err, body)
	}
}

func TestContextRateLimiterObserveAndEnforce(t *testing.T) {
	now := time.Date(2026, 12, 6, 19, 0, 0, 0, time.UTC)
	obs := NewContextRateLimiter(1, 10*time.Second, "observe", func() time.Time { return now })
	if !obs.Check("t1", "u1", "s1", "pix").Allowed {
		t.Fatal("first observe hit should be allowed")
	}
	if d := obs.Check("t1", "u1", "s1", "pix"); !d.Allowed || !d.WouldBlock {
		t.Fatalf("second observe hit should allow with wouldBlock: %+v", d)
	}

	enf := NewContextRateLimiter(1, 10*time.Second, "enforce", func() time.Time { return now })
	if !enf.Check("t1", "u1", "s1", "pix").Allowed {
		t.Fatal("first enforce hit should be allowed")
	}
	if d := enf.Check("t1", "u1", "s1", "pix"); d.Allowed || d.RetryAfterSeconds < 1 {
		t.Fatalf("second enforce hit should block: %+v", d)
	}
	now = now.Add(11 * time.Second)
	if !enf.Check("t1", "u1", "s1", "pix").Allowed {
		t.Fatal("hit after window slide should be allowed")
	}
}

func TestContextRateLimiterBoundedHashedAndSwept(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	l := NewContextRateLimiter(5, 10*time.Second, "enforce", func() time.Time { return now })
	l.maxKeys = 50
	for i := 0; i < 50; i++ {
		if !l.Check("t", fmt.Sprintf("u%d", i), "", "op").Allowed {
			t.Fatalf("key %d refused under the cap", i)
		}
	}
	for k := range l.buckets {
		if strings.Contains(k, "u1") {
			t.Fatalf("raw key kept: %s", k)
		}
	}
	over := l.Check("t", "new", "", "op")
	if !over.WouldBlock || over.Allowed || l.KeyCount() != 50 {
		t.Fatalf("new key over the cap: %+v, keys %d", over, l.KeyCount())
	}
	if !l.Check("t", "u0", "", "op").Allowed {
		t.Fatal("known key refused at the cap")
	}
	now = now.Add(11 * time.Second)
	if !l.Check("t", "new", "", "op").Allowed || l.KeyCount() != 1 {
		t.Fatalf("sweep did not run: keys %d", l.KeyCount())
	}
}

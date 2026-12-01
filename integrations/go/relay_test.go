package sentomaru

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func relayServer(t *testing.T, f *fakeClient, mutate func(*Config)) (*httptest.Server, *recordingLogger) {
	v, logger := newVerifier(t, f, mutate)
	mux := http.NewServeMux()
	mux.Handle("/integrity/", http.StripPrefix("/integrity", v.RelayHandler()))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, logger
}

func post(t *testing.T, url, body string) (*http.Response, map[string]any) {
	resp, err := http.Post(url, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp, out
}

func okMap(m map[string]any) Result[map[string]any] { return okResult(m, 200) }

func TestRelay_ErrorMap(t *testing.T) {
	cases := []struct {
		name   string
		result Result[map[string]any]
		status int
		code   string
		retry  string
		reason string
	}{
		{"enrollment ok", okResult(map[string]any{"installationId": uid1}, 201), 201, "", "", ""},
		{"app request: 400", failResult[map[string]any](400, "request-format", "", 0), 400, "request-format", "", ""},
		{"app request: replay", failResult[map[string]any](409, "replay", "", 0), 409, "replay", "", ""},
		{"hardware not proven carries the reason", failResult[map[string]any](422, "hardware-not-proven", "chain-untrusted", 0), 422, "hardware-not-proven", "", "chain-untrusted"},
		{"rate limit carries Retry-After", failResult[map[string]any](429, "rate-limited", "", 11), 429, "rate-limited", "11", ""},
		{"proof invalid reaches the app", failResult[map[string]any](401, "proof-invalid", "", 0), 401, "proof-invalid", "", ""},
		{"credential 401 never reaches the app", failResult[map[string]any](401, "workload-required", "", 0), 502, "sentomaru-integration-error", "", ""},
		{"scope 403 never reaches the app", failResult[map[string]any](403, "workload-scope", "", 0), 502, "sentomaru-integration-error", "", ""},
		{"session refusal reaches the app", failResult[map[string]any](403, "session-expired", "", 0), 403, "session-expired", "", ""},
		{"404 is the backend's", failResult[map[string]any](404, "route-format", "", 0), 502, "sentomaru-integration-error", "", ""},
		{"5xx", failResult[map[string]any](500, "internal-error", "", 0), 503, "sentomaru-unavailable", "", ""},
		{"outage", failResult[map[string]any](503, "store-unavailable", "", 0), 503, "sentomaru-unavailable", "", ""},
		{"free text is never echoed", failResult[map[string]any](409, "Bad Text <script>", "", 0), 409, "integrity-error", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeClient{enroll: func(Envelope) Result[map[string]any] { return tc.result }}
			srv, logger := relayServer(t, f, nil)
			resp, out := post(t, srv.URL+"/integrity/v1/org-a/app-a/hml/installations", "{}")
			if resp.StatusCode != tc.status {
				t.Fatalf("status %d, esperava %d (%v)", resp.StatusCode, tc.status, out)
			}
			if tc.code != "" && out["code"] != tc.code {
				t.Fatalf("code %v", out["code"])
			}
			if got := resp.Header.Get("Retry-After"); got != tc.retry {
				t.Fatalf("Retry-After %q", got)
			}
			if tc.reason != "" && out["attestationReason"] != tc.reason {
				t.Fatalf("reason %v", out)
			}
			if strings.Contains(logger.text(), "synthetic-workload-token") {
				t.Fatal("token no log")
			}
		})
	}
}

func TestRelay_EnvelopeIsTheRawRequestAndRenewalIsRelayed(t *testing.T) {
	var got Envelope
	f := &fakeClient{renew: func(e Envelope) Result[map[string]any] {
		got = e
		return okMap(map[string]any{"ttlSeconds": float64(300)})
	}}
	srv, _ := relayServer(t, f, nil)
	req, _ := http.NewRequest("POST", srv.URL+"/integrity/v1/org-a/app-a/hml/sessions?x=%7e", strings.NewReader(`{"a":1}`))
	signed(req)
	req.Header.Set("Cookie", "c=1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	// the mount point is part of what the app signed: the raw request-target is not rewritten by StripPrefix
	if resp.StatusCode != 200 || got.Request.URI != "https://consumer.example/integrity/v1/org-a/app-a/hml/sessions?x=%7e" || got.Request.Body == "" {
		t.Fatalf("%d %+v", resp.StatusCode, got.Request)
	}
	if _, ok := got.Request.Headers["cookie"]; ok {
		t.Fatal("cookie saiu")
	}
}

func TestRelay_GateScopeKillSwitchAndMethod(t *testing.T) {
	f := &fakeClient{enroll: func(Envelope) Result[map[string]any] { t.Error("não devia chamar"); return Result[map[string]any]{} }}
	srv, _ := relayServer(t, f, nil)
	if resp, out := post(t, srv.URL+"/integrity/v1/org-a/app-a/other/installations", "{}"); resp.StatusCode != 404 || out["code"] != "sentomaru-env-unknown" {
		t.Fatalf("%d %v", resp.StatusCode, out)
	}
	if resp, _ := post(t, srv.URL+"/integrity/nope", "{}"); resp.StatusCode != 404 {
		t.Fatalf("%d", resp.StatusCode)
	}
	if resp, err := http.Get(srv.URL + "/integrity/challenges"); err != nil || resp.StatusCode != 405 || resp.Header.Get("Allow") != "POST" {
		t.Fatalf("%v %v", resp, err)
	}
	off, _ := relayServer(t, f, func(c *Config) { c.Environment = EnvironmentDevelopment; c.Disabled = true })
	if resp, out := post(t, off.URL+"/integrity/v1/org-a/app-a/hml/installations", "{}"); resp.StatusCode != 503 || out["code"] != "sentomaru-disabled" {
		t.Fatalf("%d %v", resp.StatusCode, out)
	}
}

func TestRelay_BodyOverTheLimitAndMalformedTarget(t *testing.T) {
	f := &fakeClient{enroll: func(Envelope) Result[map[string]any] { t.Error("não devia chamar"); return Result[map[string]any]{} }}
	s, _ := normalize(baseConfig(t))
	rel := &Relay{s: s, client: f}
	big := &Request{Method: "POST", Target: "/x", Body: make([]byte, MaxBodyBytes+1)}
	if r := rel.CompleteEnrollment(context.Background(), big, RelayOptions{}); r.Status != 413 {
		t.Fatalf("%+v", r)
	}
	bad := &Request{Method: "POST", Target: "//evil.example/x", Body: []byte{}}
	if r := rel.CompleteEnrollment(context.Background(), bad, RelayOptions{}); r.Status != 400 || r.Body.(map[string]any)["code"] != "forward-format" {
		t.Fatalf("%+v", r)
	}
	missing := &Request{Method: "POST", Target: "/x"}
	if r := rel.RenewSession(context.Background(), missing, RelayOptions{}); r.Status != 503 || r.Body.(map[string]any)["code"] != "sentomaru-unavailable" {
		t.Fatalf("%+v", r)
	}
}

func TestRelay_Challenge(t *testing.T) {
	var sent ChallengeRequest
	f := &fakeClient{chal: func(c ChallengeRequest) Result[map[string]any] {
		sent = c
		return okResult(map[string]any{"challenge": "abc"}, 201)
	}}
	authorizer := func(_ context.Context, c Caller, _ *Request) *Denial {
		if c.Tenant == "blocked" {
			return &Denial{Status: 451, Body: map[string]any{"code": "tenant-blocked"}}
		}
		return nil
	}
	// no session
	srv, _ := relayServer(t, f, func(c *Config) {
		c.PrincipalFunc = func(*http.Request) Principal { return nil }
		c.AuthorizeCaller = authorizer
	})
	if resp, out := post(t, srv.URL+"/integrity/challenges", "{}"); resp.StatusCode != 401 || out["code"] != "authentication-required" {
		t.Fatalf("%d %v", resp.StatusCode, out)
	}
	// session without a usable caller
	srv, _ = relayServer(t, f, func(c *Config) {
		c.PrincipalFunc = func(*http.Request) Principal { return Principal{"sub": "anonymous", "tenant": "t"} }
		c.AuthorizeCaller = authorizer
	})
	if resp, out := post(t, srv.URL+"/integrity/challenges", "{}"); resp.StatusCode != 403 || out["code"] != "caller-context-missing" {
		t.Fatalf("%d %v", resp.StatusCode, out)
	}
	// no authorizer: fail closed
	srv, _ = relayServer(t, f, nil)
	if resp, out := post(t, srv.URL+"/integrity/challenges", "{}"); resp.StatusCode != 503 || out["code"] != "integrity-unavailable" {
		t.Fatalf("%d %v", resp.StatusCode, out)
	}
	// denied by the consumer
	srv, _ = relayServer(t, f, func(c *Config) {
		c.PrincipalFunc = func(*http.Request) Principal { return Principal{"sub": "u", "tenant": "blocked"} }
		c.AuthorizeCaller = authorizer
	})
	if resp, out := post(t, srv.URL+"/integrity/challenges", "{}"); resp.StatusCode != 451 || out["code"] != "tenant-blocked" {
		t.Fatalf("%d %v", resp.StatusCode, out)
	}
	// allowed: the caller comes from the SESSION, the public key from the body
	srv, _ = relayServer(t, f, func(c *Config) { c.AuthorizeCaller = authorizer })
	resp, out := post(t, srv.URL+"/integrity/challenges", `{"publicKeyPem":"-----BEGIN PUBLIC KEY-----x","subject":"attacker","tenant":"attacker"}`)
	if resp.StatusCode != 201 || out["challenge"] != "abc" || sent.Subject != "user-1" || sent.Tenant != "tenant-1" || sent.PublicKeyPEM == "" {
		t.Fatalf("%d %v %+v", resp.StatusCode, out, sent)
	}
}

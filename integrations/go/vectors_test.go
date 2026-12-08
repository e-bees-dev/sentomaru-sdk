package sentomaru

// Layers B (decision), C (configuration), E (@target-uri and negatives) and the token binding: language-neutral data in
// contracts/sdk/server-adapter-vectors-v1.json, the same that the other ports read.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

var vectors = mustReadJSON(serverAdapterVectors)

func list(key string) []map[string]any {
	var out []map[string]any
	for _, v := range vectors[key].([]any) {
		out = append(out, v.(map[string]any))
	}
	return out
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func principalOf(v any) Principal {
	m := asMap(v)
	if m == nil {
		return nil
	}
	return Principal(m)
}

func requestFromVector(v map[string]any) *Request {
	spec := newRequestSpec()
	r := asMap(v["request"])
	if p, ok := r["proof"].(string); ok {
		spec.proof = p
	}
	if n, ok := r["bodyBytes"].(float64); ok {
		spec.bodyBytes = int(n)
	}
	if u, ok := r["url"].(string); ok {
		spec.target = u
	}
	return spec.build()
}

func evaluationFromVector(m map[string]any) *Evaluation { return parseEvaluation(m) }

func scriptedClient(e map[string]any) *fakeClient {
	if e == nil {
		return &fakeClient{}
	}
	return &fakeClient{evaluate: func(EvaluationRequest) Result[*Evaluation] {
		if e["throws"] == true {
			panic("network boom")
		}
		if e["ok"] == true {
			return okResult(evaluationFromVector(asMap(e["value"])), 200)
		}
		return failResult[*Evaluation](int(e["status"].(float64)), e["code"].(string), "", 0)
	}}
}

func TestB_DecisionTable(t *testing.T) {
	handlers := map[string]func(context.Context, ChallengeContext) (ChallengeAnswer, error){
		"proceed": func(context.Context, ChallengeContext) (ChallengeAnswer, error) { return ChallengeProceed, nil },
		"refuse":  func(context.Context, ChallengeContext) (ChallengeAnswer, error) { return ChallengeRefuse, nil },
		"throw": func(context.Context, ChallengeContext) (ChallengeAnswer, error) {
			return ChallengeRefuse, errors.New("hook boom")
		},
	}
	for _, v := range list("decisions") {
		v := v
		t.Run(v["id"].(string), func(t *testing.T) {
			logger := &recordingLogger{}
			cfg := baseConfig(t)
			cfg.Logger = logger
			over := asMap(v["config"])
			applyOverrides(&cfg, over)
			if h, ok := over["challengeHandler"].(string); ok {
				cfg.ChallengeHandler = handlers[h]
			}
			bypass := asMap(over["bypassValidation"])
			if bypass != nil {
				// the validation refuses these combinations at start-up; a hand-built settings value still has to fail closed
				ok := baseConfig(t)
				ok.Logger = logger
				cfg = ok
			}
			fake := scriptedClient(asMap(v["evaluate"]))
			g := engineFor(t, cfg, fake)
			if bypass != nil {
				if bypass["failOpen"] == true {
					g.s.FailOpen = true
				}
				if bypass["enabled"] == false {
					g.s.Disabled = true
				}
			}
			route := asMap(v["route"])
			r := Route{Operation: strOf(route["operation"]), AssuranceLevel: strOf(route["assuranceLevel"]), AllowOperationReplay: route["allowOperationReplay"] == true}
			d := g.decide(context.Background(), requestFromVector(v), r, principalOf(v["principal"]))

			exp := asMap(v["expect"])
			switch exp["kind"] {
			case "proceed":
				if !d.Proceed || d.Reason != exp["reason"] {
					t.Fatalf("esperava proceed/%v, veio proceed=%v reason=%q status=%d err=%+v", exp["reason"], d.Proceed, d.Reason, d.StatusCode, d.Error)
				}
			default:
				if d.Proceed || d.StatusCode != int(exp["status"].(float64)) {
					t.Fatalf("esperava refuse/%v, veio proceed=%v status=%d err=%+v", exp["status"], d.Proceed, d.StatusCode, d.Error)
				}
				want := asMap(exp["error"])
				if d.Error == nil || d.Error.Code != want["code"] || d.Error.ChallengeKind != strOf(want["challengeKind"]) || d.Error.AttestationReason != strOf(want["attestationReason"]) {
					t.Fatalf("corpo da recusa: %+v, esperava %v", d.Error, want)
				}
			}
			if has, ok := exp["evaluationHas"].(string); ok && has == "completionReceipt" {
				if d.Evaluation == nil || d.Evaluation.CompletionReceipt == nil {
					t.Fatal("o recibo segue como campo opaco")
				}
			}
			// Never leaked: Authorization, Cookie, the workload token, the subject.
			all := logger.text()
			raw, _ := json.Marshal(fake.calls)
			all += string(raw)
			for _, secret := range []string{"user-secret-token", "session=secret", baseConfig(t).WorkloadToken} {
				if strings.Contains(all, secret) {
					t.Fatalf("vazou %q", secret)
				}
			}
			if strings.Contains(logger.text(), "user-1") {
				t.Fatal("o sujeito não vai a log")
			}
			// Sentomaru is called only when there is something to evaluate, at most once.
			if v["evaluate"] == nil && len(fake.calls) != 0 {
				t.Fatal("o Sentomaru não devia ser chamado")
			}
			if len(fake.calls) > 1 {
				t.Fatalf("mais de uma avaliação: %d", len(fake.calls))
			}
			for _, c := range fake.calls {
				if c.Operation != r.Operation {
					t.Fatal("a operação é a da rota")
				}
				var env map[string]any
				b, _ := json.Marshal(c.Request)
				_ = json.Unmarshal(b, &env)
				keys := 0
				for k := range env {
					keys++
					if k != "body" && k != "headers" && k != "method" && k != "uri" {
						t.Fatalf("campo inesperado no envelope: %s", k)
					}
				}
				if keys != 4 {
					t.Fatalf("envelope com %d campos", keys)
				}
				for h := range c.Request.Headers {
					if h == "authorization" || h == "cookie" {
						t.Fatalf("%s saiu no envelope", h)
					}
				}
			}
		})
	}
}

func TestB_NoCallWithoutProofCallerOrBody(t *testing.T) {
	for _, id := range []string{"proof-absent", "proof-only-signature", "proof-blank", "no-principal", "principal-reserved-anonymous", "evaluation-forward-format", "evaluation-body-limit"} {
		var v map[string]any
		for _, d := range list("decisions") {
			if d["id"] == id {
				v = d
			}
		}
		cfg := baseConfig(t)
		applyOverrides(&cfg, asMap(v["config"]))
		fake := allowClient()
		g := engineFor(t, cfg, fake)
		g.decide(context.Background(), requestFromVector(v), Route{Operation: "submit"}, principalOf(v["principal"]))
		if len(fake.calls) != 0 {
			t.Fatalf("%s chamou o Sentomaru", id)
		}
	}
}

func TestB_NoClientIs503(t *testing.T) {
	g := engineFor(t, baseConfig(t), nil)
	d := g.decide(context.Background(), newRequestSpec().build(), Route{Operation: "submit"}, Principal{"sub": "u", "tenant": "t"})
	if d.StatusCode != 503 || d.Error.Code != "integrity-unavailable" {
		t.Fatalf("%+v", d)
	}
}

func TestB_SignalsBindingAndScopeInTheCall(t *testing.T) {
	cfg := baseConfig(t)
	cfg.TokenBindingIDPIssuer = "https://idp.example"
	fake := allowClient()
	g := engineFor(t, cfg, fake)
	spec := newRequestSpec()
	spec.headers = [][2]string{{"X-Sentomaru-Signals", `{"a":1}`}, {"X-Sentomaru-Signals", `{"a":2}`}, {"X-Sentomaru-Operation", "ignored-header"}}
	g.decide(context.Background(), spec.build(), Route{Operation: "submit"}, Principal{"sub": "user-1", "tenant": "tenant-1", "sid": "sid-1"})
	if len(fake.calls) != 1 {
		t.Fatalf("chamadas: %d", len(fake.calls))
	}
	c := fake.calls[0]
	want, _ := ComputeTokenBinding("org-a", "app-a", "https://idp.example", "user-1", "sid-1")
	if c.ExternalTokenBindingHash != want || want == "" {
		t.Fatalf("hash %q", c.ExternalTokenBindingHash)
	}
	if c.Context != (CallerJSON{Subject: "user-1", Tenant: "tenant-1"}) {
		t.Fatalf("contexto %+v", c.Context)
	}
	if _, ok := c.Request.Headers["x-sentomaru-signals"]; ok {
		t.Fatal("dois valores de sinais são descartados")
	}
	if c.Operation != "submit" {
		t.Fatal("a operação vem da rota, não do cabeçalho")
	}
	// the operation header of the app is forwarded as part of the signed set, but never decides the operation
	if got := c.Request.Headers["x-sentomaru-operation"]; len(got) != 1 || got[0] != "ignored-header" {
		t.Fatalf("x-sentomaru-operation: %v", got)
	}
}

func TestB_TokenBindingAbsentWithoutIssuerOrClaims(t *testing.T) {
	for _, tc := range []struct {
		issuer string
		p      Principal
	}{{"", Principal{"sub": "u", "tenant": "t", "sid": "s"}}, {"https://idp.example", Principal{"sub": "u", "tenant": "t"}}} {
		cfg := baseConfig(t)
		cfg.TokenBindingIDPIssuer = tc.issuer
		fake := allowClient()
		engineFor(t, cfg, fake).decide(context.Background(), newRequestSpec().build(), Route{Operation: "submit"}, tc.p)
		if fake.calls[0].ExternalTokenBindingHash != "" {
			t.Fatal("hash não esperado")
		}
		raw, _ := json.Marshal(fake.calls[0])
		if strings.Contains(string(raw), "externalTokenBindingHash") {
			t.Fatal("o campo não vai quando vazio")
		}
	}
}

func TestB_StepUpHookIsCalledOnceWithContext(t *testing.T) {
	calls := 0
	cfg := baseConfig(t)
	cfg.ChallengeHandler = func(_ context.Context, c ChallengeContext) (ChallengeAnswer, error) {
		calls++
		if c.Operation != "submit" || len(c.ReasonCodes) != 1 || c.ReasonCodes[0] != "r1" || c.Kind != ChallengeStepUp {
			t.Errorf("contexto do gancho: %+v", c)
		}
		return ChallengeProceed, nil
	}
	fake := &fakeClient{evaluate: func(EvaluationRequest) Result[*Evaluation] {
		return okResult(&Evaluation{ProofStatus: "valid", PolicyStatus: "e", RecommendedAction: "challenge", ChallengeKind: "step_up", ReasonCodes: []string{"r1"}}, 200)
	}}
	d := engineFor(t, cfg, fake).decide(context.Background(), newRequestSpec().build(), Route{Operation: "submit"}, Principal{"sub": "u", "tenant": "t"})
	if d.Reason != "step_up_proceeded" || !d.StepUpProceeded || calls != 1 {
		t.Fatalf("%+v calls=%d", d, calls)
	}
	// a hook that panics refuses
	cfg.ChallengeHandler = func(context.Context, ChallengeContext) (ChallengeAnswer, error) { panic("boom") }
	d = engineFor(t, cfg, fake).decide(context.Background(), newRequestSpec().build(), Route{Operation: "submit"}, Principal{"sub": "u", "tenant": "t"})
	if d.Proceed || d.StatusCode != 401 {
		t.Fatalf("gancho que entra em pânico deve recusar: %+v", d)
	}
}

func TestB_MetricCarriesOnlyOperationOutcomeStatusCode(t *testing.T) {
	var seen []DecisionEvent
	cfg := baseConfig(t)
	cfg.OnDecision = func(e DecisionEvent) { seen = append(seen, e) }
	spec := newRequestSpec()
	spec.proof = "none"
	engineFor(t, cfg, nil).decide(context.Background(), spec.build(), Route{Operation: "submit"}, nil)
	if len(seen) != 1 || seen[0] != (DecisionEvent{Operation: "submit", Outcome: "refused", Status: 503, Code: "integrity-unavailable"}) {
		t.Fatalf("%+v", seen)
	}
	// a panicking metric never changes the decision
	cfg.OnDecision = func(DecisionEvent) { panic("metric") }
	d := engineFor(t, cfg, allowClient()).decide(context.Background(), newRequestSpec().build(), Route{Operation: "submit"}, Principal{"sub": "u", "tenant": "t"})
	if !d.Proceed {
		t.Fatal("a métrica não muda a decisão")
	}
}

func TestB_CancelledContextNeverFailsOpen(t *testing.T) {
	cfg := devConfig(t)
	cfg.FailOpen = true
	ctx, cancel := context.WithCancel(context.Background())
	fake := &fakeClient{evaluate: func(EvaluationRequest) Result[*Evaluation] {
		cancel()
		return failResult[*Evaluation](503, "store-unavailable", "", 0)
	}}
	d := engineFor(t, cfg, fake).decide(ctx, newRequestSpec().build(), Route{Operation: "submit"}, Principal{"sub": "u", "tenant": "t"})
	if d.Proceed || d.StatusCode != 503 || d.Error.Code != "integrity-unavailable" {
		t.Fatalf("%+v", d)
	}
}

func TestB_DefaultPolicyWarnedOnce(t *testing.T) {
	cfg := baseConfig(t)
	logger := &recordingLogger{}
	cfg.Logger = logger
	fake := &fakeClient{evaluate: func(EvaluationRequest) Result[*Evaluation] {
		e := allowEvaluation()
		e.PolicySource = "default"
		return okResult(e, 200)
	}}
	g := engineFor(t, cfg, fake)
	for i := 0; i < 3; i++ {
		g.decide(context.Background(), newRequestSpec().build(), Route{Operation: "submit"}, Principal{"sub": "u", "tenant": "t"})
	}
	if n := strings.Count(logger.text(), "política padrão"); n != 1 {
		t.Fatalf("avisos: %d", n)
	}
}

func TestC_Configuration(t *testing.T) {
	for _, v := range list("config") {
		v := v
		t.Run(v["id"].(string), func(t *testing.T) {
			cfg := baseConfig(t)
			applyOverrides(&cfg, asMap(v["input"]))
			s, err := normalize(cfg)
			if v["ok"] == true {
				if err != nil || s == nil {
					t.Fatalf("esperava válida: %v", err)
				}
				return
			}
			var ce *ConfigError
			if !errors.As(err, &ce) {
				t.Fatalf("esperava ConfigError, veio %v", err)
			}
			needle := v["error"].(string)
			found := false
			for _, e := range ce.Errors {
				found = found || strings.Contains(e, needle)
			}
			if !found {
				t.Fatalf("%q não está em %q", needle, ce.Errors)
			}
			if _, err := New(cfg); err == nil {
				t.Fatal("New tem de recusar a partida")
			}
		})
	}
}

func TestC_ProcessEnvironmentChangesNothing(t *testing.T) {
	for _, name := range []string{"ENVIRONMENT", "ENV", "GO_ENV", "APP_ENV", "GIN_MODE", "NODE_ENV"} {
		t.Setenv(name, "development")
	}
	cfg := baseConfig(t)
	cfg.FailOpen = true
	if _, err := New(cfg); err == nil {
		t.Fatal("failOpen em production tem de impedir a partida, qualquer que seja o ambiente do processo")
	}
	cfg.FailOpen = false
	v, err := New(cfg)
	if err != nil || v.Environment() != "production" {
		t.Fatalf("padrão production: %v %v", v, err)
	}
}

func TestC_KillSwitchAcknowledgedIsLoggedAsError(t *testing.T) {
	logger := &recordingLogger{}
	cfg := baseConfig(t)
	cfg.Logger = logger
	cfg.Disabled, cfg.DisabledAcknowledged = true, true
	if _, err := New(cfg); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logger.text(), "error: Sentomaru DESABILITADO") {
		t.Fatalf("log: %s", logger.text())
	}
}

func TestC_AllErrorsAtOnce(t *testing.T) {
	_, err := New(Config{FailOpen: true, AllowAnonymousContext: true})
	var ce *ConfigError
	if !errors.As(err, &ce) || len(ce.Errors) < 5 {
		t.Fatalf("%v", err)
	}
}

func TestC_TimeoutDefaultsAndEnrollmentFloor(t *testing.T) {
	s, err := normalize(baseConfig(t))
	if err != nil || s.Timeout != 2*time.Second || s.enrollmentTimeout != 10*time.Second {
		t.Fatalf("%v %v %v", err, s.Timeout, s.enrollmentTimeout)
	}
	cfg := baseConfig(t)
	cfg.Timeout, cfg.EnrollmentTimeout = 20*time.Second, 3*time.Second
	s, _ = normalize(cfg)
	if s.enrollmentTimeout != 20*time.Second {
		t.Fatal("a inscrição nunca tem menos tempo que a avaliação")
	}
}

func TestE_TargetURI(t *testing.T) {
	for _, v := range list("targets") {
		v := v
		t.Run(v["id"].(string), func(t *testing.T) {
			cfg := baseConfig(t)
			applyOverrides(&cfg, asMap(v["config"]))
			s, err := normalize(cfg)
			if err != nil {
				t.Fatal(err)
			}
			rq := asMap(v["request"])
			req := &Request{Method: "POST", Target: strOf(rq["url"]), RemoteAddr: strOf(rq["remoteAddress"]), TLS: rq["encrypted"] == true}
			if h := strOf(rq["host"]); h != "" {
				req.Headers = append(req.Headers, Header{"Host", h})
			}
			for name, value := range asMap(rq["headers"]) {
				if list, ok := value.([]any); ok {
					for _, item := range list {
						req.Headers = append(req.Headers, Header{name, item.(string)})
					}
				} else {
					req.Headers = append(req.Headers, Header{name, value.(string)})
				}
			}
			got, err := buildTargetURI(req, s, strOf(v["routeOverride"]))
			if asMap(v["expect"])["error"] != nil {
				var ff *ForwardFormatError
				if !errors.As(err, &ff) {
					t.Fatalf("esperava forward-format, veio %q / %v", got, err)
				}
				return
			}
			if err != nil || got != asMap(v["expect"])["uri"] {
				t.Fatalf("got %q err %v, esperava %v", got, err, asMap(v["expect"])["uri"])
			}
		})
	}
}

func TestTokenBindingVectors(t *testing.T) {
	for _, v := range list("tokenBinding") {
		got, ok := ComputeTokenBinding(strOf(v["org"]), strOf(v["app"]), strOf(v["idpIssuer"]), strOf(v["sub"]), strOf(v["tokenIdentifier"]))
		if v["expect"] == nil {
			if ok || got != "" {
				t.Fatalf("esperava nulo: %q", got)
			}
			continue
		}
		if !ok || got != v["expect"] {
			t.Fatalf("got %q esperava %v", got, v["expect"])
		}
	}
}

func TestB_LocalRefusalMetricCountsByClosedCode(t *testing.T) {
	var seen []DecisionEvent
	cfg := baseConfig(t)
	cfg.OnDecision = func(e DecisionEvent) { seen = append(seen, e) }
	principal := Principal{"sub": "u-secreto", "tenant": "t-secreto"}
	answering := func(r Result[*Evaluation]) *fakeClient {
		return &fakeClient{evaluate: func(EvaluationRequest) Result[*Evaluation] { return r }}
	}

	never := &fakeClient{}
	spec := newRequestSpec()
	spec.proof = "none"
	engineFor(t, cfg, never).decide(context.Background(), spec.build(), Route{Operation: "submit"}, principal)
	if len(never.calls) != 0 {
		t.Fatal("sem prova o Sentomaru não é chamado")
	}
	engineFor(t, cfg, allowClient()).decide(context.Background(), newRequestSpec().build(), Route{Operation: "submit"}, principal)
	engineFor(t, cfg, answering(Result[*Evaluation]{Status: 403, Code: "codigo-novo-do-servidor"})).
		decide(context.Background(), newRequestSpec().build(), Route{Operation: "submit"}, principal)
	deny := &Evaluation{ProofStatus: "valid", PolicyStatus: "evaluated", RecommendedAction: "deny", ReasonCodes: []string{"u-secreto"}}
	engineFor(t, cfg, answering(okResult(deny, 200))).
		decide(context.Background(), newRequestSpec().build(), Route{Operation: "submit"}, principal)

	want := []DecisionEvent{
		{Operation: "submit", Outcome: "refused", Status: 401, Code: "proof-required"},
		{Operation: "submit", Outcome: "verified", Status: 200, Code: ""},
		{Operation: "submit", Outcome: "refused", Status: 403, Code: "other"},
		{Operation: "submit", Outcome: "refused", Status: 403, Code: "other"},
	}
	if len(seen) != len(want) {
		t.Fatalf("%+v", seen)
	}
	for i := range want {
		if seen[i] != want[i] {
			t.Fatalf("evento %d: %+v, esperava %+v", i, seen[i], want[i])
		}
	}
	if strings.Contains(fmt.Sprintf("%+v", seen), "secreto") {
		t.Fatal("a métrica não leva sujeito, tenant nem reasonCode desconhecido")
	}

	cfg.OnDecision = func(DecisionEvent) { panic("metric") }
	d := engineFor(t, cfg, never).decide(context.Background(), spec.build(), Route{Operation: "submit"}, principal)
	if d.Proceed || d.StatusCode != 401 || d.Error == nil || d.Error.Code != "proof-required" {
		t.Fatalf("a métrica não muda a decisão: %+v", d)
	}
}

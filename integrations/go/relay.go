package sentomaru

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
)

var codeShape = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// 403s caused by the app's own request (the app has to see them); any other 401/403 is this backend's credential.
var sessionRefusals = map[string]struct{}{
	"session-unavailable": {}, "session-expired": {}, "operation-context": {}, "enrollment-context": {}, "installation-suspended": {},
}

// RelayResponse is what a relay route answers: a status, a JSON body and headers (Retry-After on 429).
type RelayResponse struct {
	Status  int
	Body    any
	Headers map[string]string
}

func body(status int, code string) RelayResponse {
	return RelayResponse{Status: status, Body: map[string]any{"code": code}}
}

// answerRelay is the error map of the relay: 2xx returns the typed value; 400/409/413/422/429 with the code (the problem is the
// app's request); 401 only proof-invalid/challenge-invalid; 403 only the session refusals; any other 4xx is credential, scope or
// right of THIS backend (502 sentomaru-integration-error: it never reaches the app, which could read a 401 as "log out"); 5xx or
// Sentomaru down is 503 sentomaru-unavailable. 429 carries Sentomaru's Retry-After.
func answerRelay[T any](r Result[T], what string, successStatus int, log Logger) RelayResponse {
	if r.OK {
		status := successStatus
		if r.Status >= 200 && r.Status < 300 {
			status = r.Status
		}
		return RelayResponse{Status: status, Body: r.Value}
	}
	status := r.Status
	code := r.Code
	if !codeShape.MatchString(code) { // never echoes free text
		code = "integrity-error"
	}
	_, sessionRefusal := sessionRefusals[code]
	forApp := status == 400 || status == 409 || status == 413 || status == 422 || status == 429 ||
		(status == 401 && (code == "proof-invalid" || code == "challenge-invalid")) ||
		(status == 403 && sessionRefusal)
	if forApp {
		reason := "-"
		if codeShape.MatchString(r.AttestationReason) {
			reason = r.AttestationReason
		}
		log.Warn("Sentomaru recusou " + what + ": Status=" + strconv.Itoa(status) + ", Code=" + code + ", AttestationReason=" + reason)
		out := map[string]any{"code": code}
		if reason != "-" {
			out["attestationReason"] = reason
		}
		resp := RelayResponse{Status: status, Body: out}
		if r.RetryAfterSeconds > 0 {
			resp.Headers = map[string]string{"Retry-After": strconv.Itoa(r.RetryAfterSeconds)}
		}
		return resp
	}
	if status >= 400 && status < 500 {
		log.Error("Sentomaru recusou este backend em " + what + " (credencial, escopo ou direito): Status=" + strconv.Itoa(status) + ", Code=" + code)
		return body(502, "sentomaru-integration-error")
	}
	log.Warn("Sentomaru indisponível em " + what + ": Status=" + strconv.Itoa(status) + ", Code=" + code)
	return body(503, "sentomaru-unavailable")
}

// Relay is the pair of routes the app calls on the consumer's backend, which hands them on to Sentomaru (enrollment is by
// envelope only: the app never speaks to Sentomaru). The kill switch (503 sentomaru-disabled) and the scope (404
// sentomaru-env-unknown) apply without calling Sentomaru.
type Relay struct {
	s      *settings
	client Client
}

// RelayOptions carry the scope of the route and the principal of the consumer's session.
type RelayOptions struct {
	// Env is the {env} segment of the route; "" skips the scope check.
	Env       string
	Principal Principal
}

func (r *Relay) gate(env string) *RelayResponse {
	if !r.s.enabled() {
		resp := body(503, "sentomaru-disabled")
		return &resp
	}
	if env != "" && env != r.s.Env {
		resp := body(404, "sentomaru-env-unknown")
		return &resp
	}
	return nil
}

func (r *Relay) envelope(req *Request) (Envelope, *RelayResponse) {
	msg, err := buildForwardedMessage(req, r.s, "")
	if err == nil {
		return Envelope{Request: msg}, nil
	}
	var ff *ForwardFormatError
	switch {
	case errors.Is(err, ErrBodyTooLarge):
		resp := body(413, "body-limit")
		return Envelope{}, &resp
	case errors.As(err, &ff):
		r.s.logger.Warn("Sentomaru: a requisição do app não pôde ser repassada (malformada).")
		resp := body(400, "forward-format")
		return Envelope{}, &resp
	}
	if errors.Is(err, ErrMissingRawBody) {
		r.s.logger.Error("Sentomaru: o corpo cru não foi capturado antes do repasse.")
	} else {
		r.s.logger.Error("Sentomaru: a URL pública da rota é inválida.")
	}
	resp := body(503, "sentomaru-unavailable")
	return Envelope{}, &resp
}

// IssueChallenge is the enrollment challenge for the caller of the consumer's session: 401 without a session, 403
// caller-context-missing without a usable caller, 503 without AuthorizeCaller.
func (r *Relay) IssueChallenge(ctx context.Context, req *Request, opt RelayOptions) RelayResponse {
	if refused := r.gate(opt.Env); refused != nil {
		return *refused
	}
	if opt.Principal == nil {
		return body(401, "authentication-required")
	}
	caller := r.s.callerOf(opt.Principal, req)
	if !IsUsableCaller(caller.Subject, caller.Tenant) {
		r.s.logger.Error("Sentomaru: sem sujeito/tenant da sessão autenticada para o desafio (caller-context-missing).")
		return body(403, "caller-context-missing")
	}
	if r.s.AuthorizeCaller == nil {
		r.s.logger.Error("Sentomaru: AuthorizeCaller não está configurado; o desafio é recusado.")
		return body(503, "integrity-unavailable")
	}
	if denied := r.s.AuthorizeCaller(ctx, caller, req); denied != nil {
		status := denied.Status
		if status < 400 || status >= 600 {
			status = 403
		}
		var b any = denied.Body
		if b == nil {
			b = map[string]any{"code": "caller-not-authorized"}
		}
		return RelayResponse{Status: status, Body: b}
	}
	challenge := ChallengeRequest{Subject: caller.Subject, Tenant: caller.Tenant}
	if len(req.Body) > 0 && len(req.Body) <= MaxBodyBytes {
		var parsed struct {
			PublicKeyPEM any `json:"publicKeyPem"`
		}
		if json.Unmarshal(req.Body, &parsed) == nil {
			if pem, ok := parsed.PublicKeyPEM.(string); ok {
				challenge.PublicKeyPEM = pem
			}
		}
	}
	return answerRelay(r.client.IssueChallenge(ctx, challenge), "o desafio", 201, r.s.logger)
}

// CompleteEnrollment hands the app's enrollment envelope on to Sentomaru.
func (r *Relay) CompleteEnrollment(ctx context.Context, req *Request, opt RelayOptions) RelayResponse {
	if refused := r.gate(opt.Env); refused != nil {
		return *refused
	}
	env, failure := r.envelope(req)
	if failure != nil {
		return *failure
	}
	return answerRelay(r.client.CompleteEnrollment(ctx, env), "a inscrição", 201, r.s.logger)
}

// RenewSession hands the app's renewal envelope on to Sentomaru.
func (r *Relay) RenewSession(ctx context.Context, req *Request, opt RelayOptions) RelayResponse {
	if refused := r.gate(opt.Env); refused != nil {
		return *refused
	}
	env, failure := r.envelope(req)
	if failure != nil {
		return *failure
	}
	return answerRelay(r.client.RenewSession(ctx, env), "a renovação de sessão", 200, r.s.logger)
}

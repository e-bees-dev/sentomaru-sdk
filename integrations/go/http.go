package sentomaru

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

type ctxKey int

const (
	principalKey ctxKey = iota
	decisionKey
)

// WithPrincipal attaches the claims of the session the consumer authenticated to the request context. The middleware reads
// them (unless Config.PrincipalFunc says otherwise). Put it in the consumer's own authentication middleware, which has to run
// before Protect.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalKey, p)
}

// PrincipalFromContext returns the principal attached by WithPrincipal, or nil.
func PrincipalFromContext(ctx context.Context) Principal {
	p, _ := ctx.Value(principalKey).(Principal)
	return p
}

// DecisionFromContext returns the decision of a request that Protect let through.
func DecisionFromContext(ctx context.Context) (Decision, bool) {
	d, ok := ctx.Value(decisionKey).(Decision)
	return d, ok
}

// ReadRequest builds the neutral request from an *http.Request. It reads the body up to MaxBodyBytes+1 (chunked included) and
// gives the handler the same bytes back. A Content-Length over the limit is refused without reading. The raw request-target is
// r.RequestURI (as received), never r.URL rebuilt.
func ReadRequest(r *http.Request) *Request {
	req := &Request{
		Method:     r.Method,
		Target:     r.RequestURI,
		RemoteAddr: r.RemoteAddr,
		TLS:        r.TLS != nil,
	}
	if req.Target == "" && r.URL != nil {
		req.Target = r.URL.RequestURI()
	}
	names := make([]string, 0, len(r.Header))
	for name := range r.Header {
		names = append(names, name)
	}
	sort.Strings(names)
	if r.Host != "" {
		req.Headers = append(req.Headers, Header{Name: "host", Value: r.Host})
	}
	for _, name := range names {
		for _, v := range r.Header[name] {
			req.Headers = append(req.Headers, Header{Name: strings.ToLower(name), Value: v})
		}
	}
	switch {
	case r.Body == nil || r.Body == http.NoBody:
		req.Body = []byte{}
	case r.ContentLength > MaxBodyBytes:
		req.BodyTooLarge = true
	default:
		raw, err := io.ReadAll(io.LimitReader(r.Body, MaxBodyBytes+1))
		_ = r.Body.Close()
		switch {
		case err != nil:
			req.Body = nil // not captured: an integration error, answered as unavailable
		case len(raw) > MaxBodyBytes:
			req.BodyTooLarge = true
		default:
			req.Body = raw
			r.Body = io.NopCloser(bytes.NewReader(raw))
		}
	}
	return req
}

func (v *Verifier) principalOf(r *http.Request) Principal {
	if v.s.PrincipalFunc != nil {
		return v.s.PrincipalFunc(r)
	}
	return PrincipalFromContext(r.Context())
}

func writeJSON(w http.ResponseWriter, status int, payload any, headers map[string]string) {
	for k, val := range headers {
		w.Header().Set(k, val)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

type statusWriter struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (w *statusWriter) WriteHeader(code int) {
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
		w.ResponseWriter.WriteHeader(code)
		return
	}
	if !w.wrote {
		w.status, w.wrote = code, true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if !w.wrote {
		w.status, w.wrote = http.StatusOK, true
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap lets http.ResponseController reach the real writer (Hijack, deadlines).
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// Protect is the net/http middleware of one protected operation. The operation comes from the route (a declaration of the
// consumer), never from the header. When it refuses, it answers `{code, ...}` with the status of the decision; when it lets
// the request through, the decision is in DecisionFromContext and the handler sees the same body bytes. If an operation id
// admitted for the first time ends in a 5xx (or a panic), the id is released (best effort) so the app's retry is not a 409 for 24 h.
//
// A route without Protect is not protected: the adapter does not guess what to protect.
func (v *Verifier) Protect(route Route) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			req := ReadRequest(r)
			if req.BodyTooLarge {
				w.Header().Set("Connection", "close")
			}
			if req.Body == nil && !req.BodyTooLarge {
				v.s.logger.Error("Sentomaru: o corpo cru da requisição não pôde ser lido.")
			}
			d := v.Decide(r.Context(), req, route, v.principalOf(r))
			if !d.Proceed {
				writeJSON(w, d.StatusCode, d.Error, nil)
				return
			}
			r = r.WithContext(context.WithValue(r.Context(), decisionKey, d))
			if !v.releasable(d) {
				next.ServeHTTP(w, r)
				return
			}
			sw := &statusWriter{ResponseWriter: w}
			failed := true // a panic leaves it true
			defer func() {
				if failed || sw.status >= 500 {
					v.release(r.Context(), d)
				}
			}()
			next.ServeHTTP(sw, r)
			failed = false
		})
	}
}

func (v *Verifier) releasable(d Decision) bool {
	return d.Reason == "verified" && d.Evaluation != nil && d.FirstAdmission != nil && *d.FirstAdmission &&
		d.OperationID != "" && d.Evaluation.InstallationID != "" && v.client != nil
}

func (v *Verifier) release(parent context.Context, d Decision) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), 5*time.Second)
	done := v.releaseDone
	go func() {
		defer cancel()
		defer func() {
			if recover() != nil {
				v.s.logger.Warn("Sentomaru: a liberação do id de operação falhou.")
			}
			if done != nil {
				done()
			}
		}()
		res := v.client.ReleaseOperation(ctx, d.Evaluation.InstallationID, d.OperationID)
		if !res.OK {
			v.s.logger.Warn("Sentomaru: não liberou o id de operação (" + res.Code + ").")
		}
	}()
}

// RelayHandler serves the relay routes: `POST /challenges`, `POST /v1/{org}/{app}/{env}/installations` and
// `POST /v1/{org}/{app}/{env}/sessions`, relative to where it is mounted (use http.StripPrefix). The challenge needs an
// authenticated session (Config.PrincipalFunc or WithPrincipal) and AuthorizeCaller. The envelope uses the raw request-target
// as received (StripPrefix does not change it), so the mount point is part of what the app signed.
func (v *Verifier) RelayHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimSuffix(r.URL.Path, "/")
		var kind, env string
		switch {
		case path == "/challenges":
			kind = "challenge"
		default:
			parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
			if len(parts) == 5 && parts[0] == "v1" && parts[1] != "" && parts[2] != "" && parts[3] != "" {
				switch parts[4] {
				case "installations":
					kind = "installations"
				case "sessions":
					kind = "sessions"
				}
				env = parts[3]
			}
		}
		if kind == "" {
			writeJSON(w, http.StatusNotFound, map[string]string{"code": "not-found"}, nil)
			return
		}
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"code": "method-not-allowed"}, map[string]string{"Allow": "POST"})
			return
		}
		if v.relay == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"code": "sentomaru-disabled"}, nil)
			return
		}
		req := ReadRequest(r)
		if req.BodyTooLarge {
			w.Header().Set("Connection", "close")
		}
		opt := RelayOptions{Env: env, Principal: v.principalOf(r)}
		var resp RelayResponse
		switch kind {
		case "challenge":
			resp = v.relay.IssueChallenge(r.Context(), req, opt)
		case "installations":
			resp = v.relay.CompleteEnrollment(r.Context(), req, opt)
		default:
			resp = v.relay.RenewSession(r.Context(), req, opt)
		}
		writeJSON(w, resp.Status, resp.Body, resp.Headers)
	})
}

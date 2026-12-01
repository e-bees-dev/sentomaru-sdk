// Package sentomaru is the Go server adapter of Sentomaru: it builds the RFC 9421 envelope of the consumer's request, asks the
// Sentomaru service for the decision with the backend's workload token, and applies it, failing closed.
//
// It does NOT verify any signature: the Sentomaru server verifies the proof (signature, Content-Digest, grant, nonce, policy).
// The only cryptography here is the SHA-256 of the token binding hash. Local signals stay client-observed and evadable; this
// is not a security certification of the app or of the device.
package sentomaru

import (
	"context"
)

// Verifier is the adapter: build it once with New and share it.
type Verifier struct {
	s       *settings
	client  Client
	relay   *Relay
	notices *notices
	// releaseDone is a test hook: called when a release of an operation id ends.
	releaseDone func()
}

// Option customizes New.
type Option func(*Verifier)

// WithClient replaces the HTTP client of the Sentomaru service (tests and special transports).
func WithClient(c Client) Option { return func(v *Verifier) { v.client = c } }

// New validates the configuration and builds the adapter. A *ConfigError means the application must not start. The
// environment is explicit (default production) and is never read from the process environment.
func New(cfg Config, opts ...Option) (*Verifier, error) {
	s, err := normalize(cfg)
	if err != nil {
		return nil, err
	}
	v := &Verifier{s: s, notices: newNotices()}
	for _, o := range opts {
		o(v)
	}
	if v.client == nil && s.enabled() {
		v.client = newHTTPClient(s)
	}
	if s.enabled() && v.client != nil {
		v.relay = &Relay{s: s, client: v.client}
	}
	return v, nil
}

// MustNew is New that panics on an invalid configuration, for use at start-up.
func MustNew(cfg Config, opts ...Option) *Verifier {
	v, err := New(cfg, opts...)
	if err != nil {
		panic(err)
	}
	return v
}

// Decide is the decision for one request. The principal is what the consumer's own authentication produced (nil when
// the session is not authenticated).
func (v *Verifier) Decide(ctx context.Context, req *Request, route Route, principal Principal) Decision {
	g := engine{s: v.s, client: v.client, notices: v.notices}
	return g.decide(ctx, req, route, principal)
}

// Relay returns the relay of the enrollment, renewal and challenge calls, or nil when the adapter is disabled.
func (v *Verifier) Relay() *Relay { return v.relay }

// Environment is the effective environment ("production" or "development").
func (v *Verifier) Environment() string { return v.s.Environment }

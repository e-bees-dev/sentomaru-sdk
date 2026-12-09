package sentomaru

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Plano 46 / W-B02 (#601) + W-B10 + W-B15 (#607): Shield Web parity and context-aware rate limiting for Go backends.

// WebDeviceID computes a deterministic non-PII web device identifier (web-<32 hex>), the .NET form:
// a blank part falls back, '|' becomes '_', nothing is trimmed.
func WebDeviceID(tenantPart, userPart, browserClass string) string {
	clean := func(s, fallback string) string {
		if strings.TrimSpace(s) == "" {
			return fallback
		}
		return strings.ReplaceAll(s, "|", "_")
	}
	raw := fmt.Sprintf("%s|%s|%s", clean(tenantPart, "-"), clean(userPart, "-"), clean(browserClass, "web"))
	sum := sha256.Sum256([]byte(raw))
	return "web-" + hex.EncodeToString(sum[:])[:32]
}

// PseudonymizeRef is the .NET SentomaruWebPseudonym.Derive: 43 base64url characters of HMAC-SHA256 over "domain|part|part",
// so raw session/account handles never leave the host backend. A blank key or domain, or no part, gives "" (never a pseudonym).
func PseudonymizeRef(hmacKey, domain string, parts ...string) string {
	if strings.TrimSpace(hmacKey) == "" || strings.TrimSpace(domain) == "" || len(parts) == 0 {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(hmacKey))
	mac.Write([]byte(domain + "|" + strings.Join(parts, "|")))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// WebPolicyOutcome is the result of a Shield Web policy evaluation, including OWASP A10:2025 fail-closed status.
type WebPolicyOutcome struct {
	Outcome             string
	StatusCode          int
	RequiresStepUp      bool
	FailClosedTriggered bool
	Response            map[string]any
}

// WebShieldClient wraps Sentomaru /web/* and /fraud/evaluate endpoints with per-operation fail-open/fail-closed resilience.
type WebShieldClient struct {
	base                string
	workloadToken       string
	acceptEnforce       bool
	operationResilience map[string]string
	httpClient          *http.Client
}

// NewWebShieldClient builds a scoped Shield Web client.
func NewWebShieldClient(baseAddress, org, app, env, workloadToken string, acceptEnforce bool, operationResilience map[string]string, httpClient *http.Client) *WebShieldClient {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 3 * time.Second}
	}
	// The workload token never follows a Location: redirects are returned as they are, also on a caller's client (copied, not mutated).
	noRedirect := *httpClient
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	httpClient = &noRedirect
	resilience := make(map[string]string, len(operationResilience))
	for k, v := range operationResilience {
		resilience[k] = v
	}
	base := fmt.Sprintf("%s/v1/%s/%s/%s", strings.TrimRight(baseAddress, "/"), url.PathEscape(org), url.PathEscape(app), url.PathEscape(env))
	return &WebShieldClient{
		base:                base,
		workloadToken:       workloadToken,
		acceptEnforce:       acceptEnforce,
		operationResilience: resilience,
		httpClient:          httpClient,
	}
}

func (c *WebShieldClient) postJSON(ctx context.Context, path string, payload any, extraHeaders map[string]string) (int, map[string]any, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return 0, nil, err
	}
	headers := map[string]string{"Content-Type": "application/json", "Accept": "application/json"}
	for k, v := range extraHeaders {
		headers[k] = v
	}
	return c.send(ctx, http.MethodPost, path, body, headers)
}

func (c *WebShieldClient) send(ctx context.Context, method, path string, body []byte, headers map[string]string) (int, map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.workloadToken)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var parsed map[string]any
	_ = json.Unmarshal(raw, &parsed)
	return resp.StatusCode, parsed, nil
}

// RelayCSPReport forwards a browser CSP report as received (POST web/csp-reports). An empty contentType means application/csp-report.
func (c *WebShieldClient) RelayCSPReport(ctx context.Context, rawReport []byte, contentType string) (int, error) {
	if contentType == "" {
		contentType = "application/csp-report"
	}
	status, _, err := c.send(ctx, http.MethodPost, "/web/csp-reports", rawReport, map[string]string{"Content-Type": contentType})
	return status, err
}

// RegisterWebSessionKey is POST web/session-keys (contracts/web/web-session-routes-v1.md).
func (c *WebShieldClient) RegisterWebSessionKey(ctx context.Context, payload map[string]any) (int, map[string]any, error) {
	return c.postJSON(ctx, "/web/session-keys", payload, nil)
}

// DeleteWebSessionKey is DELETE web/session-keys/{sessionRef}.
func (c *WebShieldClient) DeleteWebSessionKey(ctx context.Context, sessionRef string) (int, error) {
	if sessionRef == "" || sessionRef == "." || sessionRef == ".." {
		return 0, fmt.Errorf("sessionRef is required")
	}
	status, _, err := c.send(ctx, http.MethodDelete, "/web/session-keys/"+url.PathEscape(sessionRef), nil, nil)
	return status, err
}

// IssueWebSessionNonce is POST web/session-nonces.
func (c *WebShieldClient) IssueWebSessionNonce(ctx context.Context, sessionRef string) (int, map[string]any, error) {
	return c.postJSON(ctx, "/web/session-nonces", map[string]any{"sessionRef": sessionRef}, nil)
}

// CheckWebSessionProof is POST web/session-proofs (always advisory).
func (c *WebShieldClient) CheckWebSessionProof(ctx context.Context, payload map[string]any) (int, map[string]any, error) {
	return c.postJSON(ctx, "/web/session-proofs", payload, nil)
}

// IsAdvisoryAnswer reports the advisory answer of the web evaluation: advisory true, mode "shadow" and a non-empty recommendation.
func IsAdvisoryAnswer(data map[string]any) bool {
	advisory, _ := data["advisory"].(bool)
	mode, _ := data["mode"].(string)
	recommendation, _ := data["recommendation"].(string)
	return advisory && mode == "shadow" && recommendation != ""
}

// IsEnforcedAnswer reports the enforced answer of contract v2: advisory false, mode "enforce", recommendation "challenge" and
// challengeKind "step_up". It is valid only to a call that sent Sentomaru-Web-Contract: 2; the server sends no "enforced" field.
func IsEnforcedAnswer(data map[string]any) bool {
	advisory, ok := data["advisory"].(bool)
	mode, _ := data["mode"].(string)
	recommendation, _ := data["recommendation"].(string)
	kind, _ := data["challengeKind"].(string)
	return ok && !advisory && mode == "enforce" && recommendation == "challenge" && kind == "step_up"
}

// EvaluateWebPolicy evaluates declared web signals with per-operation fail-open / fail-closed resilience.
func (c *WebShieldClient) EvaluateWebPolicy(ctx context.Context, operation string, signals []map[string]string) WebPolicyOutcome {
	failClosed := c.operationResilience[operation] == "fail-closed"
	extra := map[string]string{}
	if c.acceptEnforce {
		extra["Sentomaru-Web-Contract"] = "2"
	}
	status, data, err := c.postJSON(ctx, "/web/evaluations", map[string]any{"operation": operation, "signals": signals}, extra)
	if err != nil || status < 200 || status >= 300 || data == nil {
		outcome := "error"
		if status > 0 {
			outcome = "http_error"
		}
		return WebPolicyOutcome{Outcome: outcome, StatusCode: status, RequiresStepUp: failClosed, FailClosedTriggered: failClosed}
	}
	enforced := IsEnforcedAnswer(data)
	if !IsAdvisoryAnswer(data) && !(c.acceptEnforce && enforced) {
		return WebPolicyOutcome{Outcome: "invalid_response", StatusCode: http.StatusBadGateway, RequiresStepUp: failClosed, FailClosedTriggered: failClosed}
	}
	outcome := "200"
	if enforced {
		outcome = "enforced"
	}
	return WebPolicyOutcome{Outcome: outcome, StatusCode: status, RequiresStepUp: enforced, Response: data}
}

// ReportWebLoginFraud submits a web login/PIX fraud evaluation with optional display-only subjectLabel (0291).
func (c *WebShieldClient) ReportWebLoginFraud(ctx context.Context, subjectID, subjectLabel, operation, tenantID, browserClass string) (int, map[string]any, error) {
	return c.ReportWebLoginFraudWith(ctx, WebLoginFraudReport{
		SubjectID: subjectID, SubjectLabel: subjectLabel, Operation: operation, TenantID: tenantID, BrowserClass: browserClass,
	})
}

// WebLoginFraudReport is the input of ReportWebLoginFraudWith. ChallengeResult and AntiAtoSignals are optional: AntiAtoSignals goes
// through AntiAtoWebSignals (wire names, contract v1.2), so a nil or non-boolean member is never sent.
type WebLoginFraudReport struct {
	SubjectID       string
	SubjectLabel    string
	Operation       string
	TenantID        string
	BrowserClass    string
	ChallengeResult string
	AntiAtoSignals  map[string]any
}

// ReportWebLoginFraudWith is ReportWebLoginFraud plus the challenge result and the Anti-ATO members of Fraud contract v1.2
// (#608, port #635), merged into webSignals as the Node port does.
func (c *WebShieldClient) ReportWebLoginFraudWith(ctx context.Context, report WebLoginFraudReport) (int, map[string]any, error) {
	payload := map[string]any{
		"deviceId":  WebDeviceID(report.TenantID, report.SubjectID, report.BrowserClass),
		"subjectId": report.SubjectID,
		"context":   map[string]any{"platform": "web", "operation": report.Operation},
	}
	if trimmed := strings.TrimSpace(report.SubjectLabel); trimmed != "" {
		payload["subjectLabel"] = trimmed
	}
	webSignals := map[string]any{}
	if report.ChallengeResult != "" {
		webSignals["challengeResult"] = report.ChallengeResult
	}
	for k, v := range AntiAtoWebSignals(report.AntiAtoSignals) {
		webSignals[k] = v
	}
	if len(webSignals) > 0 {
		payload["webSignals"] = webSignals
	}
	return c.postJSON(ctx, "/fraud/evaluate", payload, nil)
}

var (
	ja4Shape    = regexp.MustCompile(`^[0-9a-z]{10}_[0-9a-f]{12}_[0-9a-f]{12}$`)
	edgeSecret  = regexp.MustCompile(`^[!-~]{16,512}$`)
	asnText     = regexp.MustCompile(`^[0-9]{1,10}$`)
	antiAtoKeys = []string{"leakedCredentialHit", "ja4Automation", "ja4Fingerprint", "asnDatacenterOrTor", "cdpAutomation"}
)

// AntiAtoWebSignals (Plano 46 / W-B11 + W-B12, #608, port #635) keeps only the Anti-ATO members of Fraud contract v1.2 the backend
// really declared, by wire name. A nil or absent value is left out (never sent as false); a text or a number is not a boolean; a
// ja4Fingerprint outside the JA4 shape is dropped. Returns nil when nothing is left. Same behaviour as Node antiAtoWebSignals.
func AntiAtoWebSignals(signals map[string]any) map[string]any {
	out := map[string]any{}
	for _, key := range antiAtoKeys {
		switch v := signals[key].(type) {
		case string:
			if key == "ja4Fingerprint" && ja4Shape.MatchString(v) {
				out[key] = v
			}
		case bool:
			if key != "ja4Fingerprint" {
				out[key] = v
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// LeakedCredentialSignal is fail-open (#608, ExampleBackend#1819): a leaked-credential check that did not complete ("checked" not true)
// declares nothing, never "not leaked"; only the boolean "compromised" goes out, as leakedCredentialHit.
func LeakedCredentialSignal(result map[string]any) map[string]any {
	checked, _ := result["checked"].(bool)
	compromised, ok := result["compromised"].(bool)
	if !checked || !ok {
		return nil
	}
	return map[string]any{"leakedCredentialHit": compromised}
}

// EdgeSignalOptions configures EdgeWebSignals. Zero value: off.
type EdgeSignalOptions struct {
	// TrustEdgeHeaders is the opt-in (default false): false, the headers are never read.
	TrustEdgeHeaders bool
	// SharedSecret is the value the edge puts in X-Sentomaru-Edge-Auth (16 to 512 visible ASCII). Required: empty or invalid, nothing is read.
	SharedSecret string
	// TrustedProviders are the X-Sentomaru-Edge-Provider values the integrator runs (cloudflare, aws-cloudfront, fastly-compute, envoy,
	// nginx; cloudfront and fastly are aliases). Empty: nothing is read.
	TrustedProviders []string
	// DatacenterOrTorAsns is the integrator's own list (nothing is downloaded); an ASN outside it declares nothing.
	DatacenterOrTorAsns []uint64
}

var (
	edgeProviders       = map[string]bool{"cloudflare": true, "aws-cloudfront": true, "fastly-compute": true, "envoy": true, "nginx": true}
	edgeProviderAliases = map[string]string{"cloudfront": "aws-cloudfront", "fastly": "fastly-compute"}
)

func canonicalEdgeProvider(value string) string {
	v := strings.ToLower(strings.TrimSpace(value))
	if alias, ok := edgeProviderAliases[v]; ok {
		return alias
	}
	return v
}

// EdgeWebSignals (Plano 46 / W-B12 + W-B14, #608/#609, port #635) maps the X-Sentomaru-Edge-* headers of the edge connectors to
// Anti-ATO web signals, ONLY when the integrator trusts its edge (TrustEdgeHeaders) and the provider is listed: a client reaching
// the origin without the edge can forge them. The switch alone is not trust: the request must carry exactly one X-Sentomaru-Edge-Auth
// equal (fixed time) to SharedSecret; with the switch on and no valid secret nothing is read (fail closed). The JA4 text goes as
// ja4Fingerprint (the server matches its curated table); an ASN declares asnDatacenterOrTor: true only when it is in
// DatacenterOrTorAsns, otherwise nothing. Same behaviour as Node edgeWebSignals and the .NET adapter 4.37.0. Returns nil when
// nothing is declared.
func EdgeWebSignals(headers http.Header, opts EdgeSignalOptions) map[string]any {
	if !opts.TrustEdgeHeaders || headers == nil || len(opts.TrustedProviders) == 0 || !edgeSecret.MatchString(opts.SharedSecret) {
		return nil
	}
	single := func(name string, limit int) (string, bool) {
		values := headers.Values(name)
		if len(values) != 1 {
			return "", false
		}
		v := values[0]
		n := utf8.RuneCountInString(v)
		if n == 0 || n > limit || strings.Contains(v, ",") {
			return "", false
		}
		return v, true
	}
	auth, ok := single("X-Sentomaru-Edge-Auth", 512)
	if !ok {
		return nil
	}
	presented, expected := sha256.Sum256([]byte(auth)), sha256.Sum256([]byte(opts.SharedSecret))
	if subtle.ConstantTimeCompare(presented[:], expected[:]) != 1 {
		return nil
	}
	stamped, ok := single("X-Sentomaru-Edge-Provider", 64)
	if !ok {
		return nil
	}
	provider := canonicalEdgeProvider(stamped)
	if !edgeProviders[provider] {
		return nil
	}
	listed := false
	for _, p := range opts.TrustedProviders {
		if canonicalEdgeProvider(p) == provider {
			listed = true
			break
		}
	}
	if !listed {
		return nil
	}
	signals := map[string]any{}
	if ja4, ok := single("X-Sentomaru-Edge-JA4", 64); ok {
		signals["ja4Fingerprint"] = strings.TrimSpace(ja4)
	}
	if text, ok := single("X-Sentomaru-Edge-ASN", 64); ok {
		text = strings.TrimSpace(text)
		if asnText.MatchString(text) {
			if asn, err := strconv.ParseUint(text, 10, 64); err == nil && asn > 0 {
				for _, listedAsn := range opts.DatacenterOrTorAsns {
					if listedAsn == asn {
						signals["asnDatacenterOrTor"] = true
						break
					}
				}
			}
		}
	}
	return AntiAtoWebSignals(signals)
}

// ContextRateLimitDecision is returned by ContextRateLimiter.Check.
type ContextRateLimitDecision struct {
	Allowed           bool
	WouldBlock        bool
	Mode              string
	Count             int
	Limit             int
	RetryAfterSeconds int
}

// ContextRateLimiterMaxKeys caps the live keys of a ContextRateLimiter: a new key over the cap is answered as
// would-block and never stored; expired buckets are swept when the cap is reached.
const ContextRateLimiterMaxKeys = 100_000

// ContextRateLimiter implements a thread-safe sliding window keyed by (tenant, subject, session, operation).
// The key is a SHA-256 of the four parts, so no raw subject or session id stays in memory. In-process only.
type ContextRateLimiter struct {
	mu      sync.Mutex
	limit   int
	window  time.Duration
	mode    string
	now     func() time.Time
	buckets map[string][]time.Time
	maxKeys int
}

// NewContextRateLimiter creates a context-aware sliding-window rate limiter ("observe" or "enforce").
func NewContextRateLimiter(limit int, window time.Duration, mode string, clock func() time.Time) *ContextRateLimiter {
	if limit < 1 {
		limit = 60
	}
	if window <= 0 {
		window = time.Minute
	}
	if mode != "enforce" {
		mode = "observe"
	}
	if clock == nil {
		clock = time.Now
	}
	return &ContextRateLimiter{limit: limit, window: window, mode: mode, now: clock, buckets: make(map[string][]time.Time), maxKeys: ContextRateLimiterMaxKeys}
}

// KeyCount reports the live keys (tests).
func (l *ContextRateLimiter) KeyCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}

// sweep drops every bucket whose newest hit is not after cutoff (called under the lock, only at the cap).
func (l *ContextRateLimiter) sweep(cutoff time.Time) {
	for k, hits := range l.buckets {
		if len(hits) == 0 || !hits[len(hits)-1].After(cutoff) {
			delete(l.buckets, k)
		}
	}
}

// Check evaluates and records one hit for (tenant, subject, session, operation).
func (l *ContextRateLimiter) Check(tenant, subject, session, operation string) ContextRateLimitDecision {
	clean := func(s string) string {
		if s == "" {
			return "-"
		}
		return strings.ReplaceAll(s, "|", "_")
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%s", clean(tenant), clean(subject), clean(session), clean(operation))))
	key := hex.EncodeToString(sum[:])
	now := l.now()
	cutoff := now.Add(-l.window)

	l.mu.Lock()
	defer l.mu.Unlock()
	hits, known := l.buckets[key]
	if !known {
		if len(l.buckets) >= l.maxKeys {
			l.sweep(cutoff)
		}
		if len(l.buckets) >= l.maxKeys {
			return ContextRateLimitDecision{
				Allowed: l.mode == "observe", WouldBlock: true, Mode: l.mode, Count: 0, Limit: l.limit,
				RetryAfterSeconds: int(math.Max(1, math.Ceil(l.window.Seconds()))),
			}
		}
	}
	kept := hits[:0]
	for _, ts := range hits {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	wouldBlock := len(kept) >= l.limit
	if !wouldBlock {
		kept = append(kept, now)
	}
	l.buckets[key] = kept

	retry := 0
	if wouldBlock && len(kept) > 0 {
		rem := kept[0].Add(l.window).Sub(now).Seconds()
		retry = int(math.Ceil(rem))
		if retry < 1 {
			retry = 1
		}
	}
	allowed := l.mode == "observe" || !wouldBlock
	return ContextRateLimitDecision{
		Allowed:           allowed,
		WouldBlock:        wouldBlock,
		Mode:              l.mode,
		Count:             len(kept),
		Limit:             l.limit,
		RetryAfterSeconds: retry,
	}
}

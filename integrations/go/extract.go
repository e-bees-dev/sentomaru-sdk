package sentomaru

import (
	"encoding/base64"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// MaxBodyBytes is the largest body forwarded for verification (the profile limit, 64 KiB).
const MaxBodyBytes = 65536

// SignalsHeader is the client-observed signals header; only a single value is forwarded.
const SignalsHeader = "x-sentomaru-signals"

// forwardedHeaders are the only headers that leave for Sentomaru: the components covered by the RFC 9421 profile,
// Signature/Signature-Input, Content-Type/Content-Length and the client-observed signals. Authorization, Cookie and
// anything else never leave.
var forwardedHeaders = map[string]struct{}{
	"content-type": {}, "content-length": {}, "content-digest": {},
	"x-sentomaru-profile": {}, "x-sentomaru-org": {}, "x-sentomaru-app": {}, "x-sentomaru-environment": {},
	"x-sentomaru-session": {}, "x-sentomaru-operation": {},
	"signature": {}, "signature-input": {}, "x-sentomaru-signals": {},
	"x-sentomaru-operation-id": {}, "x-sentomaru-tx-signature": {},
	// #507: the coordinate the app declares, forwarded as received (byte for byte, it may be covered by the signature) and never logged.
	"x-sentomaru-location": {},
}

// IsForwardedHeader reports whether a header name is on the allowlist.
func IsForwardedHeader(name string) bool {
	_, ok := forwardedHeaders[strings.ToLower(name)]
	return ok
}

// Header is one received header line.
type Header struct{ Name, Value string }

// Request is the framework-neutral request the adapter consumes. NewRequest builds it from an *http.Request.
type Request struct {
	Method string
	// Target is the RAW request-target of origin (path + query, as received, never decoded or rebuilt).
	Target string
	// Headers keeps duplicates. Host must be among them when there is no PublicBaseURL.
	Headers []Header
	// RemoteAddr is the direct peer ("ip" or "ip:port").
	RemoteAddr string
	// TLS is true when the direct connection is TLS.
	TLS bool
	// Body is the raw received bytes. nil means "not captured" (an integration error); use a non-nil empty slice for no body.
	Body []byte
	// BodyTooLarge is set when the body went over MaxBodyBytes and was not read to the end.
	BodyTooLarge bool
}

func (r *Request) headerValues(name string) []string {
	var out []string
	for _, h := range r.Headers {
		if strings.EqualFold(h.Name, name) {
			out = append(out, h.Value)
		}
	}
	return out
}

// hasProofHeaders: both Signature and Signature-Input present and not blank. Validity is decided only by the server.
func (r *Request) hasProofHeaders() bool {
	present := func(name string) bool {
		for _, v := range r.headerValues(name) {
			if trimmed(v) != "" {
				return true
			}
		}
		return false
	}
	return present("signature-input") && present("signature")
}

func canonicalAddr(a netip.Addr) netip.Addr {
	return a.WithZone("").Unmap()
}

func parsePeer(remote string) (netip.Addr, bool) {
	host := remote
	if h, _, err := net.SplitHostPort(remote); err == nil {
		host = h
	}
	addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return netip.Addr{}, false
	}
	return canonicalAddr(addr), true
}

func fromKnownProxy(r *Request, proxies []netip.Addr) bool {
	if len(proxies) == 0 {
		return false
	}
	peer, ok := parsePeer(r.RemoteAddr)
	if !ok {
		return false
	}
	for _, p := range proxies {
		if p == peer {
			return true
		}
	}
	return false
}

// validRawTarget accepts only the characters a correct client already sends encoded. Anything else (space, non-ASCII, '\',
// '[', '|', '"', '{', '#', a bare '%') is refused instead of normalized: the proof was signed over one form only and the API
// does not normalize for us.
func validRawTarget(s string) bool {
	if s == "" || s[0] != '/' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("-._~!$&'()*+,;=:@/?", c) >= 0:
		case c == '%':
			if i+2 >= len(s) || !isHex(s[i+1]) || !isHex(s[i+2]) {
				return false
			}
			i += 2
		default:
			return false
		}
	}
	return true
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func hasDotSegment(target string) bool {
	path := target
	if q := strings.IndexByte(path, '?'); q >= 0 {
		path = path[:q]
	}
	for _, seg := range strings.Split(path, "/") {
		s := strings.ToLower(strings.ReplaceAll(strings.ToLower(seg), "%2e", "."))
		if s == "." || s == ".." {
			return true
		}
	}
	return false
}

// originOf is scheme://host[:port] in lower case, with the default port dropped.
func originOf(u *url.URL) (string, error) {
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.User != nil {
		return "", &ForwardFormatError{Reason: "the base URL is not a plain http(s) origin"}
	}
	return composeOrigin(scheme, u.Hostname(), u.Port())
}

func composeOrigin(scheme, host, port string) (string, error) {
	if host == "" {
		return "", &ForwardFormatError{Reason: "the Host is missing or malformed"}
	}
	host = strings.ToLower(host)
	if strings.Contains(host, ":") {
		addr, err := netip.ParseAddr(host)
		if err != nil {
			return "", &ForwardFormatError{Reason: "the Host is malformed"}
		}
		host = "[" + addr.String() + "]"
	}
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 0 || n > 65535 {
			return "", &ForwardFormatError{Reason: "the Host port is out of range"}
		}
		if (scheme == "http" && n == 80) || (scheme == "https" && n == 443) {
			port = ""
		} else {
			port = strconv.Itoa(n)
		}
	}
	if port != "" {
		return scheme + "://" + host + ":" + port, nil
	}
	return scheme + "://" + host, nil
}

// targetUnderPublicBase builds the @target-uri from the configured origin and the raw path+query.
func targetUnderPublicBase(origin, raw string) (string, error) {
	// A path that starts with "//" or "/\" is a network-path reference and would swap the authority.
	if strings.HasPrefix(raw, "//") || strings.HasPrefix(raw, `/\`) {
		return "", &ForwardFormatError{Reason: "the request path is a network-path reference"}
	}
	if !validRawTarget(raw) {
		return "", &ForwardFormatError{Reason: "the request target has characters that must be percent-encoded"}
	}
	if hasDotSegment(raw) {
		return "", &ForwardFormatError{Reason: "the request path has dot segments"}
	}
	target := origin + raw
	// The resolved authority has to be exactly the configured one.
	u, err := url.Parse(target)
	if err != nil || u.User != nil {
		return "", &ForwardFormatError{Reason: "the resolved authority is not the configured one"}
	}
	got, err := originOf(u)
	if err != nil || got != origin {
		return "", &ForwardFormatError{Reason: "the resolved authority is not the configured one"}
	}
	return target, nil
}

var hostPattern = regexp.MustCompile(`^(?:[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?|\[[0-9A-Fa-f:.]+\])(?::\d{1,5})?$`)

func splitHostPort(h string) (host, port string) {
	if strings.HasPrefix(h, "[") {
		end := strings.IndexByte(h, ']')
		host = h[1:end]
		port = strings.TrimPrefix(h[end+1:], ":")
		return
	}
	if i := strings.LastIndexByte(h, ':'); i >= 0 {
		return h[:i], h[i+1:]
	}
	return h, ""
}

func targetFromRequest(r *Request, proxies []netip.Addr) (string, error) {
	raw := r.Target
	if !validRawTarget(raw) || strings.HasPrefix(raw, "//") {
		return "", &ForwardFormatError{Reason: "the request target is not a plain origin-form path"}
	}
	if hasDotSegment(raw) {
		return "", &ForwardFormatError{Reason: "the request path has dot segments"}
	}
	scheme := "http"
	if r.TLS {
		scheme = "https"
	}
	host := ""
	if hosts := r.headerValues("host"); len(hosts) == 1 {
		host = trimmed(hosts[0])
	}
	if fromKnownProxy(r, proxies) {
		if proto := r.headerValues("x-forwarded-proto"); len(proto) == 1 && trimmed(proto[0]) == "https" {
			scheme = "https"
		}
		fwd := r.headerValues("x-forwarded-host")
		if len(fwd) > 1 {
			return "", &ForwardFormatError{Reason: "several X-Forwarded-Host values"}
		}
		if len(fwd) == 1 && trimmed(fwd[0]) != "" {
			host = trimmed(fwd[0])
		}
	}
	if !hostPattern.MatchString(host) {
		return "", &ForwardFormatError{Reason: "the Host is missing or malformed"}
	}
	h, port := splitHostPort(host)
	origin, err := composeOrigin(scheme, h, port)
	if err != nil {
		return "", err
	}
	return origin + raw, nil
}

// buildTargetURI is the @target-uri, in this order: the route override, the configured PublicBaseURL, the request itself.
// X-Forwarded-Proto/Host count only when the direct peer is in KnownProxies. It is never rebuilt from a parsed URL: path
// and query leave as they arrived.
func buildTargetURI(r *Request, s *settings, publicBaseOverride string) (string, error) {
	origin := s.publicOrigin
	if publicBaseOverride != "" {
		u, err := url.Parse(publicBaseOverride)
		if err != nil || u.Host == "" {
			return "", err2("the route's public base URL is not a valid URL")
		}
		if origin, err = originOf(u); err != nil {
			return "", err2("the route's public base URL is not a valid origin")
		}
	}
	if origin != "" {
		return targetUnderPublicBase(origin, r.Target)
	}
	return targetFromRequest(r, s.proxies)
}

type integrationError string

func (e integrationError) Error() string { return string(e) }

// err2 is a configuration slip of the integration (not of the request): it ends as 503, never as 400.
func err2(msg string) error { return integrationError(msg) }

// ForwardedMessage is the envelope sent to Sentomaru (the ForwardedMessageDto).
type ForwardedMessage struct {
	Method  string              `json:"method"`
	URI     string              `json:"uri"`
	Headers map[string][]string `json:"headers"`
	Body    string              `json:"body"`
}

func rawBodyOf(r *Request) ([]byte, error) {
	if r.BodyTooLarge {
		return nil, ErrBodyTooLarge
	}
	if r.Body == nil {
		return nil, ErrMissingRawBody
	}
	if len(r.Body) > MaxBodyBytes {
		return nil, ErrBodyTooLarge
	}
	return r.Body, nil
}

// buildForwardedMessage assembles the ForwardedMessageDto: Base64 of the raw bytes, "" when empty.
func buildForwardedMessage(r *Request, s *settings, publicBaseOverride string) (*ForwardedMessage, error) {
	uri, err := buildTargetURI(r, s, publicBaseOverride)
	if err != nil {
		return nil, err
	}
	body, err := rawBodyOf(r)
	if err != nil {
		return nil, err
	}
	headers := map[string][]string{}
	for _, h := range r.Headers {
		name := strings.ToLower(h.Name)
		if _, ok := forwardedHeaders[name]; ok {
			headers[name] = append(headers[name], h.Value)
		}
	}
	// Client-observed signals count only as one value; several are dropped (absent = unknown).
	if v, ok := headers[SignalsHeader]; ok && len(v) != 1 {
		delete(headers, SignalsHeader)
	}
	return &ForwardedMessage{
		Method:  strings.ToUpper(r.Method),
		URI:     uri,
		Headers: headers,
		Body:    base64.StdEncoding.EncodeToString(body),
	}, nil
}

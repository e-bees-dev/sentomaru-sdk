package sentomaru

// Layer A: the envelope the adapter builds from the consumer's request is what the app signed. It uses the shared SDK vectors
// (sdk-vectors-v1.json, read through the sdkVectors constant of helpers_test.go)
// and VERIFIES the ECDSA P-256 signature over the RFC 9421 base rebuilt only from the envelope (what the Sentomaru server does),
// with the standard library. Without the byte-for-byte proof of body, URL and headers the server would refuse.

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"math/big"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

func sdkPositives(t *testing.T) ([]map[string]any, *ecdsa.PublicKey) {
	file := readJSON(t, sdkVectors)
	der, err := base64.StdEncoding.DecodeString(file["pythonPublicKeySpki"].(string))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, v := range file["vectors"].([]any) {
		if m := v.(map[string]any); m["kind"] == "positive" {
			out = append(out, m)
		}
	}
	return out, parsed.(*ecdsa.PublicKey)
}

var componentPattern = regexp.MustCompile(`"([^"]+)"`)

func signatureBase(m *ForwardedMessage) string {
	params := strings.TrimPrefix(m.Headers["signature-input"][0], "sig1=")
	inside := params[1:strings.Index(params, ")")]
	var lines []string
	for _, c := range componentPattern.FindAllStringSubmatch(inside, -1) {
		switch c[1] {
		case "@method":
			lines = append(lines, `"@method": `+m.Method)
		case "@target-uri":
			lines = append(lines, `"@target-uri": `+m.URI)
		default:
			lines = append(lines, `"`+c[1]+`": `+strings.Join(m.Headers[c[1]], ", "))
		}
	}
	lines = append(lines, `"@signature-params": `+params)
	return strings.Join(lines, "\n")
}

func signatureValid(pub *ecdsa.PublicKey, m *ForwardedMessage) bool {
	sig := regexp.MustCompile(`^sig1=:(.+):$`).FindStringSubmatch(m.Headers["signature"][0])
	raw, err := base64.StdEncoding.DecodeString(sig[1])
	if err != nil || len(raw) != 64 {
		return false
	}
	digest := sha256.Sum256([]byte(signatureBase(m)))
	return ecdsa.Verify(pub, digest[:], new(big.Int).SetBytes(raw[:32]), new(big.Int).SetBytes(raw[32:]))
}

func envelopeSettings(t *testing.T, publicBase string) *settings {
	s, err := normalize(Config{
		Environment: EnvironmentDevelopment, BaseAddress: "http://127.0.0.1:1", PublicBaseURL: publicBase,
		Org: "org-a", App: "app-a", Env: "hml", WorkloadToken: "t", Logger: &recordingLogger{},
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func requestOfSDKVector(t *testing.T, v map[string]any, mutate func(*Request)) (*Request, *settings) {
	in := v["input"].(map[string]any)
	target, err := url.Parse(in["targetUri"].(string))
	if err != nil {
		t.Fatal(err)
	}
	origin := target.Scheme + "://" + target.Host
	req := &Request{Method: in["method"].(string), Target: strings.TrimPrefix(in["targetUri"].(string), origin)}
	for name, value := range in["headers"].(map[string]any) {
		req.Headers = append(req.Headers, Header{name, value.(string)})
	}
	req.Headers = append(req.Headers,
		Header{"Content-Digest", v["expected"].(map[string]any)["contentDigest"].(string)},
		Header{"Signature-Input", v["python"].(map[string]any)["signatureInput"].(string)},
		Header{"Signature", v["python"].(map[string]any)["signature"].(string)},
		Header{"Authorization", "Bearer x"}, Header{"Cookie", "c=1"})
	body, err := base64.StdEncoding.DecodeString(in["body"].(string))
	if err != nil {
		t.Fatal(err)
	}
	req.Body = body
	if mutate != nil {
		mutate(req)
	}
	return req, envelopeSettings(t, origin)
}

func mustBase64(t *testing.T, s string) []byte {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestA_SDKVectorsHaveWhatIsExpected(t *testing.T) {
	positives, _ := sdkPositives(t)
	routes := map[any]bool{}
	for _, v := range positives {
		routes[v["route"]] = true
	}
	if len(positives) < 40 || !routes["enrollment"] || !routes["evaluation"] {
		t.Fatalf("positivos: %d %v", len(positives), routes)
	}
}

func TestA_EnvelopeReproducesURIBodyAndHeadersAndTheSignatureVerifies(t *testing.T) {
	positives, pub := sdkPositives(t)
	for _, v := range positives {
		v := v
		t.Run(v["id"].(string), func(t *testing.T) {
			req, s := requestOfSDKVector(t, v, nil)
			in := v["input"].(map[string]any)
			msg, err := buildForwardedMessage(req, s, "")
			if err != nil {
				t.Fatal(err)
			}
			if msg.URI != in["targetUri"] || msg.Method != in["method"] || msg.Body != in["body"] {
				t.Fatalf("envelope: %s %s", msg.Method, msg.URI)
			}
			for name := range msg.Headers {
				if !IsForwardedHeader(name) {
					t.Fatalf("%s fora da allowlist", name)
				}
			}
			if _, ok := msg.Headers["authorization"]; ok {
				t.Fatal("authorization saiu")
			}
			if _, ok := msg.Headers["cookie"]; ok {
				t.Fatal("cookie saiu")
			}
			for name, value := range in["headers"].(map[string]any) {
				if got := msg.Headers[strings.ToLower(name)]; len(got) != 1 || got[0] != value {
					t.Fatalf("cabeçalho %s: %v", name, got)
				}
			}
			body, _ := base64.StdEncoding.DecodeString(msg.Body)
			sum := sha256.Sum256(body)
			if "sha-256=:"+base64.StdEncoding.EncodeToString(sum[:])+":" != v["expected"].(map[string]any)["contentDigest"] {
				t.Fatal("Content-Digest do corpo encaminhado")
			}
			want, _ := base64.StdEncoding.DecodeString(v["expected"].(map[string]any)["signatureBase"].(string))
			if signatureBase(msg) != string(want) {
				t.Fatalf("base de assinatura:\n%s\n---\n%s", signatureBase(msg), want)
			}
			if !signatureValid(pub, msg) {
				t.Fatal("assinatura ECDSA P-256 não confere")
			}
		})
	}
}

func TestA_OneChangedByteBreaksTheSignature(t *testing.T) {
	positives, pub := sdkPositives(t)
	var v map[string]any
	for _, p := range positives {
		if p["id"] == "op-signed-signals" {
			v = p
		}
	}
	build := func(mutate func(*Request)) *ForwardedMessage {
		req, s := requestOfSDKVector(t, v, mutate)
		m, err := buildForwardedMessage(req, s, "")
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	if !signatureValid(pub, build(nil)) {
		t.Fatal("o original tem de conferir")
	}
	if signatureValid(pub, build(func(r *Request) { r.Target = "/p0/org-a/app-a/hml/operations/submit?channel=fielD" })) {
		t.Fatal("URI trocada tem de quebrar")
	}
	// the signature covers the body only through Content-Digest, which the server recomputes from the forwarded bytes
	changed := build(func(r *Request) { r.Body = append([]byte(nil), r.Body...); r.Body[0] ^= 1 })
	if digest := sha256.Sum256(mustBase64(t, changed.Body)); "sha-256=:"+base64.StdEncoding.EncodeToString(digest[:])+":" == v["expected"].(map[string]any)["contentDigest"] {
		t.Fatal("um byte trocado no corpo tem de mudar o Content-Digest")
	}
	m := build(nil)
	m.Headers["x-sentomaru-operation"] = []string{"other"}
	if signatureValid(pub, m) {
		t.Fatal("cabeçalho assinado trocado tem de quebrar")
	}
	other := sha256.Sum256([]byte(`{"value":4}`))
	if "sha-256=:"+base64.StdEncoding.EncodeToString(other[:])+":" == v["expected"].(map[string]any)["contentDigest"] {
		t.Fatal("o digest de outro corpo não pode ser igual")
	}
}

func TestA_EmptyBinaryAndUTF8BodiesLeaveByteForByte(t *testing.T) {
	s := envelopeSettings(t, "https://consumer.example")
	send := func(body []byte) *ForwardedMessage {
		m, err := buildForwardedMessage(&Request{Method: "post", Target: "/x", Body: body}, s, "")
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	if m := send([]byte{}); m.Body != "" || m.Method != "POST" {
		t.Fatalf("%+v", m)
	}
	binary := make([]byte, 256)
	for i := range binary {
		binary[i] = byte(i)
	}
	if got, _ := base64.StdEncoding.DecodeString(send(binary).Body); string(got) != string(binary) {
		t.Fatal("binário")
	}
	utf8 := []byte(`{"nome":"São João 🐝"}`)
	if got, _ := base64.StdEncoding.DecodeString(send(utf8).Body); string(got) != string(utf8) {
		t.Fatal("utf-8")
	}
}

func TestE_BodyLimitUncapturedBodyAndDuplicateHeaders(t *testing.T) {
	s := envelopeSettings(t, "https://consumer.example")
	base := func() *Request { return &Request{Method: "POST", Target: "/x"} }
	r := base()
	r.Body = make([]byte, MaxBodyBytes)
	if _, err := buildForwardedMessage(r, s, ""); err != nil {
		t.Fatal("65536 passa")
	}
	r.Body = make([]byte, MaxBodyBytes+1)
	if _, err := buildForwardedMessage(r, s, ""); err != ErrBodyTooLarge {
		t.Fatalf("65537: %v", err)
	}
	r = base()
	r.Body, r.BodyTooLarge = []byte{1}, true
	if _, err := buildForwardedMessage(r, s, ""); err != ErrBodyTooLarge {
		t.Fatalf("BodyTooLarge: %v", err)
	}
	if _, err := buildForwardedMessage(base(), s, ""); err != ErrMissingRawBody {
		t.Fatalf("sem corpo capturado: %v", err)
	}
	r = base()
	r.Body = []byte{}
	r.Headers = []Header{{"X-Sentomaru-Signals", "a"}, {"x-sentomaru-signals", "b"}, {"X-Sentomaru-Org", "o1"}, {"X-Sentomaru-Org", "o2"}}
	m, err := buildForwardedMessage(r, s, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := m.Headers["x-sentomaru-signals"]; ok {
		t.Fatal("sinais duplicados são descartados")
	}
	if got := m.Headers["x-sentomaru-org"]; len(got) != 2 || got[0] != "o1" || got[1] != "o2" {
		t.Fatalf("duplicata preservada: %v", got)
	}
	r.Headers = []Header{{"X-Sentomaru-Signals", "a"}}
	if m, _ = buildForwardedMessage(r, s, ""); len(m.Headers["x-sentomaru-signals"]) != 1 {
		t.Fatal("um valor de sinais passa")
	}
}

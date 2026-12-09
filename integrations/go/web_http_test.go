package sentomaru

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestWebSharedVectors(t *testing.T) {
	raw, err := os.ReadFile(serverAdapterVectors)
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		WebDeviceID []struct {
			Name     string
			Input    []string
			Expected string
		}
		PseudonymizeRef []struct {
			Name, Key, Domain, Expected string
			Parts                       []string
		}
	}
	refs, err := os.ReadFile("../../contracts/sdk/pseudonym-ref-vectors-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(refs, &file); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &file); err != nil || len(file.WebDeviceID) < 7 || len(file.PseudonymizeRef) < 5 {
		t.Fatalf("vectors: %v, %d and %d cases", err, len(file.WebDeviceID), len(file.PseudonymizeRef))
	}
	for _, c := range file.WebDeviceID {
		if got := WebDeviceID(c.Input[0], c.Input[1], c.Input[2]); got != c.Expected {
			t.Errorf("%s: %s != %s", c.Name, got, c.Expected)
		}
	}
	for _, c := range file.PseudonymizeRef {
		if got := PseudonymizeRef(c.Key, c.Domain, c.Parts...); got != c.Expected {
			t.Errorf("%s: %s != %s", c.Name, got, c.Expected)
		}
	}
}

func TestWebShieldRoutesAgainstALocalServer(t *testing.T) {
	var seen []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("authorization: %q", r.Header.Get("Authorization"))
		}
		seen = append(seen, r.Method+" "+r.URL.EscapedPath()+" "+r.Header.Get("Content-Type")+" "+string(body))
		if strings.HasSuffix(r.URL.Path, "/moved") {
			http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"advisory":true,"mode":"shadow","recommendation":"allow"}`))
	}))
	defer server.Close()
	c := NewWebShieldClient(server.URL, "o", "a", "hml", "tok", false, nil, nil)
	ctx := context.Background()
	check := func(status int, err error) {
		t.Helper()
		if err != nil || status != 200 {
			t.Fatalf("status %d err %v", status, err)
		}
	}
	if o := c.EvaluateWebPolicy(ctx, "pix", []map[string]string{}); o.Outcome != "200" {
		t.Fatalf("evaluate: %+v", o)
	}
	s0, _, err0 := c.ReportWebLoginFraud(ctx, "u1", "", "login", "", "")
	check(s0, err0)
	seen = nil
	check(c.RelayCSPReport(ctx, []byte("{}"), ""))
	s, _, err := c.RegisterWebSessionKey(ctx, map[string]any{"sessionRef": "r"})
	check(s, err)
	check(c.DeleteWebSessionKey(ctx, "a/b"))
	s, _, err = c.IssueWebSessionNonce(ctx, "r")
	check(s, err)
	s, _, err = c.CheckWebSessionProof(ctx, map[string]any{"sessionRef": "r"})
	check(s, err)
	want := []string{
		"POST /v1/o/a/hml/web/csp-reports application/csp-report {}",
		`POST /v1/o/a/hml/web/session-keys application/json {"sessionRef":"r"}`,
		"DELETE /v1/o/a/hml/web/session-keys/a%2Fb  ",
		`POST /v1/o/a/hml/web/session-nonces application/json {"sessionRef":"r"}`,
		`POST /v1/o/a/hml/web/session-proofs application/json {"sessionRef":"r"}`,
	}
	if strings.Join(seen, "\n") != strings.Join(want, "\n") {
		t.Fatalf("seen:\n%s", strings.Join(seen, "\n"))
	}
	status, err := c.DeleteWebSessionKey(ctx, "moved")
	if err != nil || status != http.StatusTemporaryRedirect || len(seen) != 6 {
		t.Fatalf("a redirect must not be followed: %d %v %d", status, err, len(seen))
	}
}

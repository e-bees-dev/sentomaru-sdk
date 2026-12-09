package sentomaru

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

// #635: Anti-ATO and edge-header (X-Sentomaru-Edge-*) helpers against the same neutral cases as the other ports. Failure classes: a
// nil or non-boolean value sent as false; an incomplete leaked-credential check sent as "not leaked"; an edge header read without the
// switch, without the right secret or from an unlisted provider; a repeated header accepted; an ASN outside the integrator's list sent
// as "clean".
const webAntiAtoVectors = "../../contracts/sdk/web-anti-ato-vectors-v1.json"

func vectorCases(t *testing.T, section string) []map[string]any {
	t.Helper()
	raw := readJSON(t, webAntiAtoVectors)[section].([]any)
	out := make([]map[string]any, 0, len(raw))
	for _, c := range raw {
		out = append(out, c.(map[string]any))
	}
	return out
}

func expectedMap(v any) map[string]any {
	if v == nil {
		return nil
	}
	return v.(map[string]any)
}

func TestAntiAtoWebSignalsVectors(t *testing.T) {
	for _, c := range vectorCases(t, "antiAtoWebSignals") {
		input, _ := c["input"].(map[string]any)
		if got := AntiAtoWebSignals(input); !reflect.DeepEqual(got, expectedMap(c["expected"])) {
			t.Errorf("%s: got %v want %v", c["name"], got, c["expected"])
		}
	}
}

func TestLeakedCredentialSignalVectors(t *testing.T) {
	for _, c := range vectorCases(t, "leakedCredentialSignal") {
		input, _ := c["input"].(map[string]any)
		if got := LeakedCredentialSignal(input); !reflect.DeepEqual(got, expectedMap(c["expected"])) {
			t.Errorf("%s: got %v want %v", c["name"], got, c["expected"])
		}
	}
}

func TestEdgeWebSignalsVectors(t *testing.T) {
	for _, c := range vectorCases(t, "edgeWebSignals") {
		o := c["options"].(map[string]any)
		opts := EdgeSignalOptions{}
		opts.TrustEdgeHeaders, _ = o["trustEdgeHeaders"].(bool)
		opts.SharedSecret, _ = o["sharedSecret"].(string)
		for _, p := range o["trustedProviders"].([]any) {
			opts.TrustedProviders = append(opts.TrustedProviders, p.(string))
		}
		for _, a := range o["datacenterOrTorAsns"].([]any) {
			opts.DatacenterOrTorAsns = append(opts.DatacenterOrTorAsns, uint64(a.(float64)))
		}
		headers := http.Header{}
		for name, values := range c["headers"].(map[string]any) {
			for _, v := range values.([]any) {
				headers.Add(name, v.(string))
			}
		}
		if got := EdgeWebSignals(headers, opts); !reflect.DeepEqual(got, expectedMap(c["expected"])) {
			t.Errorf("%s: got %v want %v", c["name"], got, c["expected"])
		}
	}
}

func TestReportWebLoginFraudWithVectors(t *testing.T) {
	for _, c := range vectorCases(t, "reportWebLoginFraud") {
		var body map[string]any
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewDecoder(r.Body).Decode(&body)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"decision":"Allow","riskScore":0}`))
		}))
		input := c["input"].(map[string]any)
		report := WebLoginFraudReport{SubjectID: "uid-1", Operation: "web_login"}
		report.ChallengeResult, _ = input["challengeResult"].(string)
		report.AntiAtoSignals, _ = input["antiAtoSignals"].(map[string]any)
		client := NewWebShieldClient(srv.URL, "ebees", "portal", "hml", "tok", false, nil, srv.Client())
		status, _, err := client.ReportWebLoginFraudWith(context.Background(), report)
		srv.Close()
		if err != nil || status != 200 {
			t.Fatalf("%s: status=%d err=%v", c["name"], status, err)
		}
		got, present := body["webSignals"]
		if c["expectedWebSignals"] == nil {
			if present {
				t.Errorf("%s: webSignals sent %v", c["name"], got)
			}
		} else if !reflect.DeepEqual(got, c["expectedWebSignals"]) {
			t.Errorf("%s: got %v want %v", c["name"], got, c["expectedWebSignals"])
		}
	}
}

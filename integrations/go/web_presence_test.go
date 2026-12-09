package sentomaru

// Vetores do contrato, os mesmos que o .NET, o Node e o Java leem: contracts/web/web-presence-receipt-vectors-v1.json (recibos assinados
// pelo servidor e cópias alteradas, com a chave publicada e outra chave).

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

const presenceReceiptVectors = "../../contracts/web/web-presence-receipt-vectors-v1.json"

type receiptVectorFile struct {
	KeyID string            `json:"keyId"`
	Keys  map[string]string `json:"keys"`
	Cases []struct {
		Name     string          `json:"name"`
		Key      string          `json:"key"`
		Verifies bool            `json:"verifies"`
		Receipt  json.RawMessage `json:"receipt"`
	} `json:"cases"`
}

func readReceiptVectors(t *testing.T) receiptVectorFile {
	t.Helper()
	raw, err := os.ReadFile(presenceReceiptVectors)
	if err != nil {
		t.Fatal(err)
	}
	var file receiptVectorFile
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	return file
}

func decodeReceipt(t *testing.T, raw json.RawMessage) PresenceReceipt {
	t.Helper()
	var r PresenceReceipt
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestPresenceReceiptEverySharedVectorWithThePEMAndWithAKeyIDLookup(t *testing.T) {
	file := readReceiptVectors(t)
	if len(file.Cases) != 19 {
		t.Fatalf("expected 19 cases, got %d", len(file.Cases))
	}
	for _, c := range file.Cases {
		r := decodeReceipt(t, c.Receipt)
		if got := VerifyPresenceReceipt(r, file.Keys[c.Key]); got != c.Verifies {
			t.Errorf("%s: got %v", c.Name, got)
		}
		// The published key is trusted only under its own keyId; "other" stands for a key the receipt does not name.
		key := c.Key
		lookup := func(keyID string) string {
			if key == "published" {
				if keyID == file.KeyID {
					return file.Keys["published"]
				}
				return ""
			}
			return file.Keys["other"]
		}
		if got := VerifyPresenceReceiptWith(r, lookup); got != c.Verifies {
			t.Errorf("%s (lookup): got %v", c.Name, got)
		}
	}
}

func TestPresenceReceiptBadInputIsFalseAndMatchesComparesFiveMembers(t *testing.T) {
	file := readReceiptVectors(t)
	var valid PresenceReceipt
	for _, c := range file.Cases {
		if c.Name == "valid" {
			valid = decodeReceipt(t, c.Receipt)
		}
	}
	for _, pemText := range []string{"", "not a pem", "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----"} {
		if VerifyPresenceReceipt(valid, pemText) {
			t.Fatalf("verified with %q", pemText)
		}
	}
	if VerifyPresenceReceiptWith(valid, func(string) string { panic("boom") }) || VerifyPresenceReceiptWith(valid, nil) {
		t.Fatal("a failing lookup verified")
	}
	// A verifiedAt sent as a string does not decode into the receipt.
	var r PresenceReceipt
	if err := json.Unmarshal([]byte(`{"verifiedAt":"4102444800"}`), &r); err == nil {
		t.Fatal("string verifiedAt decoded")
	}
	negative := valid
	negative.VerifiedAt = -1
	if _, ok := PresenceReceiptMessage(negative); ok {
		t.Fatal("negative verifiedAt accepted")
	}
	message, ok := PresenceReceiptMessage(valid)
	if !ok || len(strings.Split(string(message), "\n")) != 12 {
		t.Fatalf("message: %q %v", message, ok)
	}
	want := PresenceExpectation{valid.Scope, valid.SubjectRef, valid.Operation, valid.OperationID, valid.PayloadDigest}
	if !PresenceReceiptMatches(valid, want) {
		t.Fatal("matches false for its own members")
	}
	for i, changed := range []PresenceExpectation{
		{want.Scope + "x", want.SubjectRef, want.Operation, want.OperationID, want.PayloadDigest},
		{want.Scope, want.SubjectRef + "x", want.Operation, want.OperationID, want.PayloadDigest},
		{want.Scope, want.SubjectRef, want.Operation + "x", want.OperationID, want.PayloadDigest},
		{want.Scope, want.SubjectRef, want.Operation, want.OperationID + "x", want.PayloadDigest},
		{want.Scope, want.SubjectRef, want.Operation, want.OperationID, want.PayloadDigest + "x"},
	} {
		if PresenceReceiptMatches(valid, changed) {
			t.Fatalf("member %d changed still matches", i)
		}
	}
	if !CanonicalBase64URL(valid.Nonce, 16) || CanonicalBase64URL(valid.Nonce[:21]+"N", 16) || CanonicalBase64URL(valid.Nonce, 15) {
		t.Fatal("canonical base64url")
	}
}

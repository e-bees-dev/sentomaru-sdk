package sentomaru

// Plano 46 / W-B02 (paridade com o Sentomaru.AspNetCore): conferência offline do recibo de presença web (#636). A asserção WebAuthn quem
// confere é o servidor Sentomaru; aqui só se confere o RECIBO que o servidor emitiu, com a chave pública do Trust já publicada
// (ECDSA P-256, SHA-256, assinatura IEEE P1363 de 64 bytes), sem segredo nenhum e só com a biblioteca padrão.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"regexp"
	"strconv"
	"strings"
)

// PresenceReceiptSchema is the only receipt schema this check accepts.
const PresenceReceiptSchema = "sentomaru-web-presence-receipt/2"

// PresenceReceipt is the receipt member of a verified presence answer.
type PresenceReceipt struct {
	Schema             string `json:"schema"`
	Scope              string `json:"scope"`
	SubjectRef         string `json:"subjectRef"`
	Operation          string `json:"operation"`
	OperationID        string `json:"operationId"`
	PayloadDigest      string `json:"payloadDigest"`
	Nonce              string `json:"nonce"`
	CredentialIDSha256 string `json:"credentialIdSha256"`
	UserVerified       bool   `json:"userVerified"`
	RpID               string `json:"rpId"`
	VerifiedAt         int64  `json:"verifiedAt"`
	KeyID              string `json:"keyId"`
	Signature          string `json:"signature"`
}

var (
	presenceRefRe       = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	presenceOperationRe = regexp.MustCompile(`^[a-z0-9._-]{1,64}$`)
	presenceScopeRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}/[a-z0-9][a-z0-9-]{0,62}/[a-z0-9][a-z0-9-]{0,62}$`)
	presenceRpIDRe      = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
	presenceKeyIDRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,79}$`)
	b64URLRe            = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
)

// The largest verifiedAt the other ports accept (2^53 - 1, the JavaScript safe integer).
const maxPresenceVerifiedAt = 1<<53 - 1

// CanonicalBase64URL reports base64url without padding that decodes to exactly length bytes and is canonical (the low bits of the last
// character are zero).
func CanonicalBase64URL(text string, length int) bool {
	if len(text) != (length*4+2)/3 || !b64URLRe.MatchString(text) {
		return false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(text)
	return err == nil && len(raw) == length && base64.RawURLEncoding.EncodeToString(raw) == text
}

// PresenceReceiptMessage is the bytes the Trust key signed: the twelve members joined by LF, without a final LF. ok is false when the
// schema is not v2 or a member is out of format.
func PresenceReceiptMessage(r PresenceReceipt) (message []byte, ok bool) {
	if r.Schema != PresenceReceiptSchema || !presenceScopeRe.MatchString(r.Scope) || !presenceRefRe.MatchString(r.SubjectRef) ||
		!presenceOperationRe.MatchString(r.Operation) || !presenceRefRe.MatchString(r.OperationID) ||
		!CanonicalBase64URL(r.PayloadDigest, 32) || !CanonicalBase64URL(r.Nonce, 16) || !CanonicalBase64URL(r.CredentialIDSha256, 32) ||
		len(r.RpID) > 253 || !presenceRpIDRe.MatchString(r.RpID) || !presenceKeyIDRe.MatchString(r.KeyID) ||
		r.VerifiedAt < 0 || r.VerifiedAt > maxPresenceVerifiedAt {
		return nil, false
	}
	presence := "up"
	if r.UserVerified {
		presence = "uv"
	}
	return []byte(strings.Join([]string{r.Schema, r.Scope, r.SubjectRef, r.Operation, r.OperationID, r.PayloadDigest, r.Nonce,
		r.CredentialIDSha256, presence, r.RpID, strconv.FormatInt(r.VerifiedAt, 10), r.KeyID}, "\n")), true
}

func p256PublicKey(pemText string) *ecdsa.PublicKey {
	block, _ := pem.Decode([]byte(strings.TrimSpace(pemText)))
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil
	}
	key, ok := parsed.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil
	}
	return key
}

// VerifyPresenceReceipt checks the receipt offline with the Trust public key PEM of its keyId (from
// /.well-known/sentomaru-trust-keys/keys/{keyId}.pub). False for anything else; it never panics. It proves that the Sentomaru server
// issued the receipt, not that it is recent nor that it is for this operation: compare VerifiedAt with your window and use
// PresenceReceiptMatches.
func VerifyPresenceReceipt(r PresenceReceipt, publicKeyPEM string) bool {
	return VerifyPresenceReceiptWith(r, func(string) string { return publicKeyPEM })
}

// VerifyPresenceReceiptWith is VerifyPresenceReceipt with a lookup keyId -> PEM ("" when unknown): only the key the receipt names is asked.
func VerifyPresenceReceiptWith(r PresenceReceipt, lookup func(keyID string) string) (verified bool) {
	defer func() {
		if recover() != nil {
			verified = false
		}
	}()
	message, ok := PresenceReceiptMessage(r)
	if !ok || !CanonicalBase64URL(r.Signature, 64) || lookup == nil {
		return false
	}
	pemText := lookup(r.KeyID)
	if strings.TrimSpace(pemText) == "" {
		return false
	}
	key := p256PublicKey(pemText)
	if key == nil {
		return false
	}
	sig, _ := base64.RawURLEncoding.DecodeString(r.Signature)
	digest := sha256.Sum256(message)
	return ecdsa.Verify(key, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
}

// PresenceExpectation is what the receipt must name for this operation.
type PresenceExpectation struct {
	Scope, SubjectRef, Operation, OperationID, PayloadDigest string
}

// PresenceReceiptMatches reports that the receipt is for this scope (org/app/env), account, operation, id and digest (exact comparison).
// Alone it proves nothing: use it together with VerifyPresenceReceipt.
func PresenceReceiptMatches(r PresenceReceipt, want PresenceExpectation) bool {
	return r.Scope == want.Scope && r.SubjectRef == want.SubjectRef && r.Operation == want.Operation &&
		r.OperationID == want.OperationID && r.PayloadDigest == want.PayloadDigest
}

package sentomaru

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"strconv"
)

// ComputeTokenBinding is the E-06 hash: hex(SHA-256("{org}:{app}:{idpIssuer}:{sub}:{tokenIdentifier}")). It returns "" (and false)
// when any part is blank: an empty identifier would make the hash stable per user. The token, the subject and the identifier
// never go to Sentomaru. SHA-256 from the standard library is the only cryptography in this package.
func ComputeTokenBinding(org, app, idpIssuer, sub, tokenIdentifier string) (string, bool) {
	for _, p := range []string{org, app, idpIssuer, sub, tokenIdentifier} {
		if trimmed(p) == "" {
			return "", false
		}
	}
	sum := sha256.Sum256([]byte(org + ":" + app + ":" + idpIssuer + ":" + sub + ":" + tokenIdentifier))
	return hex.EncodeToString(sum[:]), true
}

// claimString reads a claim as text: strings as they are, numbers in their plain decimal form.
func claimString(p Principal, name string) (string, bool) {
	v, ok := p[name]
	if !ok || v == nil {
		return "", false
	}
	switch t := v.(type) {
	case string:
		return t, true
	case float64:
		if math.IsNaN(t) || math.IsInf(t, 0) {
			return "", false
		}
		return strconv.FormatFloat(t, 'f', -1, 64), true
	case int, int32, int64, uint, uint32, uint64, float32:
		return fmt.Sprint(t), true
	}
	return "", false
}

// bindingFor derives the hash from the claims of the ALREADY authenticated principal (`sub`; `sid`, else `jti`).
func (s *settings) bindingFor(p Principal) (string, bool) {
	if s.TokenBindingIDPIssuer == "" || p == nil {
		return "", false
	}
	sub, ok := claimString(p, "sub")
	if !ok {
		sub, _ = claimString(p, "nameid")
	}
	id, ok := claimString(p, "sid")
	if !ok {
		id, _ = claimString(p, "jti")
	}
	return ComputeTokenBinding(s.Org, s.App, s.TokenBindingIDPIssuer, sub, id)
}

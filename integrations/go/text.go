package sentomaru

import (
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// trimmed removes Unicode white space and the byte order mark (what a JavaScript trim removes).
func trimmed(s string) string {
	return strings.TrimFunc(s, func(r rune) bool { return unicode.IsSpace(r) || r == 0xFEFF })
}

// normalizeName applies the comparison the reserved names use: trim, then Unicode NFKC (golang.org/x/text/unicode/norm), then
// lower case. It is the same comparison the .NET adapter and the server make ("ｄｅｆａｕｌｔ", "𝐝𝐞𝐟𝐚𝐮𝐥𝐭", "ᵈᵉfault" all become "default").
func normalizeName(s string) string {
	return strings.ToLower(norm.NFKC.String(trimmed(s)))
}

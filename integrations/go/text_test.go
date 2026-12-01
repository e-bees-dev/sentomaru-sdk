package sentomaru

import "testing"

// The shared vector principal-reserved-default-nfkc covers fullwidth letters; these are forms only a full NFKC folds.
func TestReservedUsesFullNFKC(t *testing.T) {
	for _, v := range []string{"ｄｅｆａｕｌｔ", "𝐝𝐞𝐟𝐚𝐮𝐥𝐭", "ⓓⓔⓕⓐⓤⓛⓣ", "ᵈᵉfault", "ＤＥＦＡＵＬＴ", "  anonymous ", "ａｎｏｎｙｍｏｕｓ"} {
		if !reserved(v) {
			t.Errorf("%q devia ser reservado", v)
		}
	}
	for _, v := range []string{"defaults", "def ault", "user-1", ""} {
		if reserved(v) {
			t.Errorf("%q não devia ser reservado", v)
		}
	}
}

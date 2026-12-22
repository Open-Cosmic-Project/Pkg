package ui

import "testing"

func TestCandyBarExactWidth(t *testing.T) {
	for w := 10; w < 60; w++ {
		for pct := 0; pct <= 100; pct += 7 {
			for _, fr := range []bool{true, false} {
				if got := len([]rune(CandyBar(w, pct, fr))); got != w+2 {
					t.Fatalf("w=%d pct=%d frame=%v: ancho %d, esperaba %d: %q", w, pct, fr, got, w+2, CandyBar(w, pct, fr))
				}
			}
		}
	}
}

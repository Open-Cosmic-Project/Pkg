package ui

import (
	"bytes"
	"testing"
)

func TestCandyBar(t *testing.T) {
	for _, c := range []struct {
		pct   int
		frame bool
		want  string
	}{
		{0, true, "[C o o o o ]"},
		{50, false, "[-----c o o]"},
		{100, true, "[----------]"},
		{150, true, "[----------]"},
	} {
		if got := CandyBar(10, c.pct, c.frame); got != c.want {
			t.Errorf("pct=%d: got %q, want %q", c.pct, got, c.want)
		}
	}
}

func TestRawHasNoPrefix(t *testing.T) {
	var out, err bytes.Buffer
	u := NewPlain(&out, &err)
	u.Raw("%s %s", "hola", "1.0")
	if out.String() != "hola 1.0\n" {
		t.Fatalf("%q", out.String())
	}
}

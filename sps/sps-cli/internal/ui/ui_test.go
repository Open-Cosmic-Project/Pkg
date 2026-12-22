package ui

import (
	"bytes"
	"strings"
	"testing"
	"time"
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

func TestFormats(t *testing.T) {
	for _, c := range []struct{ got, want string }{
		{Size(0), "0,0 B"},
		{Size(1562), "1,5 KiB"},
		{Size(4172380), "4,0 MiB"},
		{Size(5 << 30), "5,0 GiB"},
		{SizeTotal(5267 << 20), "5267,00 MiB"},
		{Rate(798 * 1024), "798 KiB/s"},
		{Rate(7.13 * 1024 * 1024), "7,13 MiB/s"},
		{Rate(34.5 * 1024 * 1024), "34,5 MiB/s"},
		{Rate(1484 * 1024), "1,45 MiB/s"},
		{Clock(69 * time.Second), "01:09"},
		{Clock(3725 * time.Second), "01:02:05"},
	} {
		if c.got != c.want {
			t.Errorf("got %q want %q", c.got, c.want)
		}
	}
}

func fixed(u *UI, now *time.Time) { u.now = func() time.Time { return *now } }

func TestDownloadLinePlain(t *testing.T) {
	var out, err bytes.Buffer
	u := NewPlain(&out, &err)
	now := time.Unix(1000, 0)
	fixed(u, &now)
	d := u.NewDownload("sps-0.3.1-arm64", 15)
	d.Update(10, 100) // sin terminal no se escribe nada intermedio
	now = now.Add(2 * time.Second)
	d.Finish(4 << 20)
	got := out.String()
	want := " sps-0.3.1-arm64    4,0 MiB 2,00 MiB/s 00:02 [" + strings.Repeat("-", 28) + "] 100%\n"
	if got != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	if len(strings.TrimSuffix(got, "\n")) != 80 {
		t.Fatalf("la línea debe ocupar todo el ancho (80), ocupa %d", len(got)-1)
	}
}

func TestDownloadRedrawsOnTTY(t *testing.T) {
	var out, err bytes.Buffer
	u := NewPlain(&out, &err)
	u.tty = true
	now := time.Unix(1000, 0)
	fixed(u, &now)
	d := u.NewDownload("x", 8)
	d.Update(10, 100)
	now = now.Add(10 * time.Millisecond)
	d.Update(20, 100) // menos de 100 ms: no se redibuja
	now = now.Add(200 * time.Millisecond)
	d.Update(50, 100)
	d.Finish(100)
	s := out.String()
	if strings.Count(s, "\r") != 3 || !strings.HasSuffix(s, "100%\n") || strings.Contains(s, " 20%") {
		t.Fatalf("%q", s)
	}
}

func TestTxLine(t *testing.T) {
	var out, err bytes.Buffer
	u := NewPlain(&out, &err)
	u.Tx(3, 12, "instalando sps")
	got := out.String()
	if !strings.HasPrefix(got, "( 3/12) instalando sps ") || !strings.HasSuffix(got, "] 100%\n") || len(got) != 81 {
		t.Fatalf("%q (%d)", got, len(got))
	}
}

func TestList(t *testing.T) {
	var out, err bytes.Buffer
	u := NewPlain(&out, &err)
	u.List("Paquetes (2)", []string{"a-1", "b-2 [tool]"})
	if out.String() != "Paquetes (2) a-1  b-2 [tool]\n" {
		t.Fatalf("%q", out.String())
	}
	out.Reset()
	u.cols = func() int { return 20 }
	u.List("Paquetes (3)", []string{"aaaa-1", "bbbb-2", "cccc-3"})
	if out.String() != "Paquetes (3) aaaa-1\n             bbbb-2\n             cccc-3\n" {
		t.Fatalf("%q", out.String())
	}
}

func TestDownloadLineNeverExceedsTerminal(t *testing.T) {
	var out, err bytes.Buffer
	u := NewPlain(&out, &err)
	for _, cols := range []int{70, 80, 100, 137} {
		u.cols = func() int { return cols }
		for _, size := range []int64{0, 1562, 653*1024 + 700, 1023*1024 + 900, 5 << 30} {
			for _, el := range []time.Duration{time.Second, 61 * time.Minute} {
				for _, pct := range []int{0, 16, 100} {
					if l := u.dlLine("sps-0.3.1-arm64", 15, size, float64(size), el, pct, true); len([]rune(l)) > cols {
						t.Fatalf("cols=%d size=%d el=%v: %d columnas: %q", cols, size, el, len([]rune(l)), l)
					}
				}
			}
		}
	}
}

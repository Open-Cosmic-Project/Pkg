package engine

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fake(t *testing.T, body string) string {
	p := filepath.Join(t.TempDir(), "sps-engine")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRunEvents(t *testing.T) {
	bin := fake(t, `echo '{"t":"section","msg":"hola"}'; echo 'no soy json'; echo '{"t":"pkg","id":"a","version":"1","files":["x","y"]}'`)
	var got []Event
	if err := Run(context.Background(), bin, []string{"query"}, &bytes.Buffer{}, func(e Event) { got = append(got, e) }); err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].Msg != "hola" || got[1].T != "warn" || got[2].ID != "a" || len(got[2].Files) != 2 {
		t.Fatalf("%+v", got)
	}
}

func TestRunError(t *testing.T) {
	bin := fake(t, `echo '{"t":"error","msg":"firma inválida"}'; exit 1`)
	err := Run(context.Background(), bin, nil, &bytes.Buffer{}, func(Event) {})
	if err == nil || err.Error() != "firma inválida" {
		t.Fatalf("%v", err)
	}
	// salida con fallo pero sin evento: se informa igualmente
	bin = fake(t, `exit 3`)
	if err := Run(context.Background(), bin, nil, &bytes.Buffer{}, func(Event) {}); err == nil || !strings.Contains(err.Error(), "terminó con error") {
		t.Fatalf("%v", err)
	}
}

func TestRunPassesJSONFlagAndArgs(t *testing.T) {
	bin := fake(t, `printf '{"t":"info","msg":"%s"}\n' "$*"`)
	var msg string
	Run(context.Background(), bin, []string{"install", "--root", "/r", "--", "--json"}, &bytes.Buffer{}, func(e Event) { msg = e.Msg })
	if msg != "install --json --root /r -- --json" {
		t.Fatalf("%q", msg)
	}
}

func TestLocateNeverUsesPath(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "sps-engine"), []byte("#!/bin/sh\n"), 0o755)
	t.Setenv("PATH", d)
	t.Setenv("SPS_ENGINE", "")
	if p, err := Locate(); err == nil && strings.HasPrefix(p, d) {
		t.Fatalf("no debe buscar en PATH: %s", p)
	}
	t.Setenv("SPS_ENGINE", filepath.Join(d, "sps-engine"))
	if p, err := Locate(); err != nil || p != filepath.Join(d, "sps-engine") {
		t.Fatalf("%q %v", p, err)
	}
}

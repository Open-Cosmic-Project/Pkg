package app

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Open-Cosmic-Project/Pkg/sps/internal/cli"
	"github.com/Open-Cosmic-Project/Pkg/sps/internal/ui"
)

func write(t *testing.T, p, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLoadConfig(t *testing.T) {
	root := t.TempDir()
	write(t, root+"/etc/sps.d/sps.conf", "# prueba\nChannel = nebula\nArch=arm64\nRepos = main space\n")
	write(t, root+"/etc/sps.d/mirrorlist", "# uno\nServer = http://192.168.1.17:8080/\nserver = https://otra.example/sps\n")
	cfg, err := LoadConfig(root)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Channel != "nebula" || cfg.Arch != "arm64" || strings.Join(cfg.Repos, ",") != "main,space" {
		t.Fatalf("config: %+v", cfg)
	}
	if len(cfg.Servers) != 2 || cfg.Servers[0] != "http://192.168.1.17:8080" || cfg.Servers[1] != "https://otra.example/sps" {
		t.Fatalf("servers: %v", cfg.Servers)
	}
}

func TestLoadConfigRejects(t *testing.T) {
	cases := map[string][2]string{
		"sin canal":         {"Arch = arm64\n", "Server = http://a\n"},
		"canal con ruta":    {"Channel = ../x\n", "Server = http://a\n"},
		"repo con barra":    {"Channel = nebula\nArch = arm64\nRepos = a/b\n", "Server = http://a\n"},
		"clave desconocida": {"Channel = nebula\nArch = arm64\nFoo = 1\n", "Server = http://a\n"},
		"esquema ftp":       {"Channel = nebula\nArch = arm64\n", "Server = ftp://a\n"},
		"url con query":     {"Channel = nebula\nArch = arm64\n", "Server = http://a/?x=1\n"},
		"línea sin igual":   {"Channel = nebula\nArch = arm64\n", "http://a\n"},
		"clave de mirror":   {"Channel = nebula\nArch = arm64\n", "Foo = http://a\n"},
	}
	for name, c := range cases {
		root := t.TempDir()
		write(t, root+"/etc/sps.d/sps.conf", c[0])
		write(t, root+"/etc/sps.d/mirrorlist", c[1])
		if _, err := LoadConfig(root); err == nil {
			t.Errorf("%s: debió fallar", name)
		}
	}
}

func TestFetchLimits(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			w.Write([]byte("hola"))
		case "/big":
			w.Write(bytes.Repeat([]byte("x"), 100))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	if b, err := fetch(ctx, srv.Client(), srv.URL+"/ok", 10); err != nil || string(b) != "hola" {
		t.Fatalf("ok: %q %v", b, err)
	}
	if _, err := fetch(ctx, srv.Client(), srv.URL+"/big", 50); err == nil || !strings.Contains(err.Error(), "demasiado grande") {
		t.Fatalf("big: %v", err)
	}
	if _, err := fetch(ctx, srv.Client(), srv.URL+"/nope", 10); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("404: %v", err)
	}
}

// motor falso: acepta index.json si vale GOOD, o index.db.zst si vale GOODDB; registra sus argumentos.
func fakeEngine(t *testing.T, dir string) string {
	p := filepath.Join(dir, "fake-engine")
	script := `#!/bin/sh
echo "$@" >> "` + dir + `/engine-args.txt"
src=""
while [ $# -gt 0 ]; do [ "$1" = --src ] && src="$2"; shift; done
if [ -f "$src/index.db.zst" ]; then
  if [ "$(cat "$src/index.db.zst")" = GOODDB ] && [ -f "$src/index.db.zst.sig" ]; then echo '{"t":"step","msg":"verificado"}'; exit 0; fi
  echo '{"t":"error","msg":"esquema 99 no soportado"}'; exit 1
fi
if [ "$(cat "$src/index.json")" = GOOD ] && [ -f "$src/index.json.sig" ]; then
  echo '{"t":"step","msg":"verificado"}'; exit 0
fi
echo '{"t":"error","msg":"firma inválida"}'; exit 1
`
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func newEnv(t *testing.T, root string, servers ...string) Env {
	write(t, root+"/etc/sps.d/sps.conf", "Channel = nebula\nArch = arm64\n")
	var ml strings.Builder
	for _, s := range servers {
		ml.WriteString("Server = " + s + "\n")
	}
	write(t, root+"/etc/sps.d/mirrorlist", ml.String())
	return Env{Engine: fakeEngine(t, t.TempDir()), UI: ui.New(), Stderr: os.Stderr}
}

func mirror(t *testing.T, body string, hits *int32) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(hits, 1)
		switch r.URL.Path {
		case "/pkg/nebula/main/arm64/index.json":
			w.Write([]byte(body))
		case "/pkg/nebula/main/arm64/index.json.sig":
			w.Write([]byte("firma"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestSyncFailoverSkipsBadMirror(t *testing.T) {
	var h1, h2 int32
	bad := mirror(t, "TAMPERED", &h1)
	good := mirror(t, "GOOD", &h2)
	root := t.TempDir()
	e := newEnv(t, root, bad.URL, good.URL)
	c := &cli.Command{Op: 'S', Refresh: true}
	if err := e.SyncAll(context.Background(), c, root); err != nil {
		t.Fatal(err)
	}
	if h1 != 3 || h2 != 3 { // por mirror: index.db.zst (404), index.json, index.json.sig
		t.Fatalf("peticiones: mala=%d buena=%d (esperaba 3 y 3)", h1, h2)
	}
	left, _ := filepath.Glob(root + "/var/cache/sps/sync-*")
	if len(left) != 0 {
		t.Fatalf("quedaron temporales: %v", left)
	}
}

func TestSyncAllMirrorsBad(t *testing.T) {
	var h int32
	bad := mirror(t, "TAMPERED", &h)
	dead := httptest.NewServer(http.NotFoundHandler())
	dead.Close()
	root := t.TempDir()
	e := newEnv(t, root, dead.URL, bad.URL)
	err := e.SyncAll(context.Background(), &cli.Command{Op: 'S', Refresh: true}, root)
	if err == nil || !strings.Contains(err.Error(), "main") {
		t.Fatalf("debió fallar nombrando el repo: %v", err)
	}
	if _, err := os.Stat(root + "/var/lib/sps"); err == nil {
		t.Fatal("la CLI no debe crear estado local: eso es del motor")
	}
}

func TestSyncPassesRepoKeys(t *testing.T) {
	var h int32
	good := mirror(t, "GOOD", &h)
	root := t.TempDir()
	e := newEnv(t, root, good.URL)
	if err := e.SyncAll(context.Background(), &cli.Command{Op: 'S', Refresh: true, RepoKeys: "/k"}, root); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(filepath.Dir(e.Engine), "engine-args.txt"))
	if !strings.Contains(string(b), "sync --json --root "+root+" --repo main --src ") || !strings.Contains(string(b), "--repo-keys /k") {
		t.Fatalf("argumentos del motor: %q", b)
	}
}

func TestSoloRefrescar(t *testing.T) {
	yes := []string{"-Sy", "--sync --refresh"}
	_ = yes
	for args, want := range map[string]bool{"-Sy": true, "-Syu": false, "-Sy foo": false, "-S foo": false, "-Ss x": false, "-U a.sps": false} {
		c, err := cli.Parse(strings.Fields(args))
		if err != nil {
			t.Fatal(args, err)
		}
		if got := soloRefrescar(c); got != want {
			t.Errorf("%s: got %v want %v", args, got, want)
		}
	}
}

// mirror con SQLite: sirve index.db.zst (+ .sig) y, opcionalmente, también index.json.
func mirrorDB(t *testing.T, db, js string, hits *[]string) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*hits = append(*hits, filepath.Base(r.URL.Path))
		switch filepath.Base(r.URL.Path) {
		case "index.db.zst":
			w.Write([]byte(db))
		case "index.db.zst.sig", "index.json.sig":
			w.Write([]byte("firma"))
		case "index.json":
			if js == "" {
				http.NotFound(w, r)
				return
			}
			w.Write([]byte(js))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestSyncPrefiereSQLite(t *testing.T) {
	var hits []string
	srv := mirrorDB(t, "GOODDB", "GOOD", &hits)
	root := t.TempDir()
	e := newEnv(t, root, srv.URL)
	if err := e.SyncAll(context.Background(), &cli.Command{Op: 'S', Refresh: true}, root); err != nil {
		t.Fatal(err)
	}
	if strings.Join(hits, ",") != "index.db.zst,index.db.zst.sig" {
		t.Fatalf("peticiones: %v (no debía tocar index.json)", hits)
	}
}

func TestSyncSQLiteRechazadoPorElMotorCaeAlJSON(t *testing.T) {
	var hits []string
	srv := mirrorDB(t, "VIEJO-ESQUEMA", "GOOD", &hits)
	root := t.TempDir()
	e := newEnv(t, root, srv.URL)
	if err := e.SyncAll(context.Background(), &cli.Command{Op: 'S', Refresh: true}, root); err != nil {
		t.Fatal(err)
	}
	if strings.Join(hits, ",") != "index.db.zst,index.db.zst.sig,index.json,index.json.sig" {
		t.Fatalf("peticiones: %v", hits)
	}
}

func TestSyncSQLiteYJSONMalosFalla(t *testing.T) {
	var hits []string
	srv := mirrorDB(t, "MALO", "MALO", &hits)
	root := t.TempDir()
	e := newEnv(t, root, srv.URL)
	if err := e.SyncAll(context.Background(), &cli.Command{Op: 'S', Refresh: true}, root); err == nil {
		t.Fatal("debió fallar")
	}
}

func TestSyncMirrorCaidaNoPruebaElJSONDeLaMismaMirror(t *testing.T) {
	dead := httptest.NewServer(http.NotFoundHandler())
	url := dead.URL
	dead.Close()
	var hits []string
	good := mirrorDB(t, "GOODDB", "GOOD", &hits)
	root := t.TempDir()
	e := newEnv(t, root, url, good.URL)
	if err := e.SyncAll(context.Background(), &cli.Command{Op: 'S', Refresh: true}, root); err != nil {
		t.Fatal(err)
	}
}

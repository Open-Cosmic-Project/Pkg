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
	"github.com/Open-Cosmic-Project/Pkg/sps/internal/engine"
	"github.com/Open-Cosmic-Project/Pkg/sps/internal/ui"
)

// plan falso: una actualización (alfa, app) y una instalación nueva (beta, tool). Los .sps miden 4 bytes.
const fakePlan = `echo '{"t":"plan","repo":"main","id":"alfa","package_kind":"app","version":"2.0","file":"alfa-2.0-arm64.sps","size":4,"installed":"1.0"}'
echo '{"t":"plan","repo":"main","id":"beta","package_kind":"tool","version":"1.5","file":"beta-1.5-arm64.sps","size":4}'`

// motor falso de -S: acepta un .sps solo si contiene GOOD y emite los mismos eventos que el motor real.
func fakeRepoEngine(t *testing.T, dir string) string {
	p := filepath.Join(dir, "fake-engine")
	script := `#!/bin/sh
cmd="$1"; shift
src=""; target=""; info=""
while [ $# -gt 0 ]; do
  case "$1" in --src) src="$2" ;; --info) info=1 ;; --) target="$2" ;; esac
  shift
done
case "$cmd" in
plan) ` + fakePlan + `; exit 0 ;;
catalog)
  [ "$target" = nada ] && exit 0
  if [ -n "$info" ]; then
    echo '{"t":"cat","repo":"main","id":"beta","package_kind":"tool","version":"1.5","size":2048,"developer":"ABC","dependencies":["libx>=1.0","liby"],"installed":"1.0"}'
  else
    echo '{"t":"cat","repo":"main","id":"alfa","package_kind":"app","version":"2.0","size":4}'
    echo '{"t":"cat","repo":"main","id":"beta","package_kind":"tool","version":"1.5","size":4,"installed":"1.0"}'
  fi
  exit 0 ;;
install-repo)
  id="${target%%=*}"; ver="${target##*=}"
  f="$src/$id-$ver-arm64.sps"
  if [ "$(cat "$f")" != GOOD ]; then echo '{"t":"error","msg":"SHA-256 distinto del índice"}'; exit 1; fi
  echo "{\"t\":\"step\",\"msg\":\"$id-$ver-arm64.sps: tamaño, SHA-256 y firma del desarrollador ABC verificados\"}"
  if [ "$id" = alfa ]; then echo '{"t":"section","msg":"Actualizando alfa 1.0 -> 2.0"}'; else echo '{"t":"section","msg":"Instalando beta 1.5 (tool)"}'; fi
  echo "{\"t\":\"step\",\"msg\":\"$id $ver instalado en /r/usr/apps/$id\"}"
  exit 0 ;;
esac
exit 2
`
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func pkgMirror(t *testing.T, body string, hits *int32) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(hits, 1)
		switch r.URL.Path {
		case "/pkg/nebula/main/arm64/apps/alfa-2.0-arm64.sps", "/pkg/nebula/main/arm64/tools/beta-1.5-arm64.sps":
			w.Write([]byte(body))
		case "/pkg/nebula/main/arm64/apps/alfa-2.0-arm64.sps.sig", "/pkg/nebula/main/arm64/tools/beta-1.5-arm64.sps.sig":
			w.Write([]byte("sig"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func repoEnv(t *testing.T, root string, confirm func(string) bool, servers ...string) (Env, *bytes.Buffer, *bytes.Buffer) {
	write(t, root+"/etc/sps.d/sps.conf", "Channel = nebula\nArch = arm64\n")
	write(t, root+"/etc/sps.d/mirrorlist", "Server = "+strings.Join(servers, "\nServer = ")+"\n")
	var out, errb bytes.Buffer
	return Env{Engine: fakeRepoEngine(t, t.TempDir()), UI: ui.NewPlain(&out, &errb), Stderr: &errb, Confirm: confirm}, &out, &errb
}

func TestInstallLooksLikePacman(t *testing.T) {
	var h int32
	m := pkgMirror(t, "GOOD", &h)
	root := t.TempDir()
	var asked []string
	e, out, errb := repoEnv(t, root, func(q string) bool { asked = append(asked, q); return true }, m.URL)
	if err := e.RunRepo(context.Background(), &cli.Command{Op: 'S', SysUpgrade: true}, root); err != nil {
		t.Fatalf("%v\n%s%s", err, out, errb)
	}
	s := out.String()
	for _, want := range []string{
		":: Iniciando actualización completa del sistema...",
		"Paquete  ", "Versión antigua  Versión nueva", "main/alfa ", "main/beta [tool]",
		"Tamaño total de la descarga:  0,00 MiB",
		":: Obteniendo los paquetes...", " alfa-2.0-arm64 ", " beta-1.5-arm64 ",
		":: Procesando los cambios de los paquetes...",
		"(1/2) comprobando la firma del paquete", "(1/2) actualizando alfa",
		"(2/2) comprobando la firma del paquete", "(2/2) instalando beta",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("falta %q en:\n%s", want, s)
		}
	}
	if strings.Contains(s, "==>") || strings.Contains(s, "instalado en") {
		t.Errorf("quedó estilo makepkg o texto interno del motor:\n%s", s)
	}
	if len(asked) != 1 || asked[0] != "¿Continuar con la instalación?" {
		t.Errorf("confirmación: %q", asked)
	}
	// orden: lista -> descarga -> transacción
	if !(strings.Index(s, "Tamaño total") < strings.Index(s, "Obteniendo") && strings.Index(s, "Obteniendo") < strings.Index(s, "Procesando")) {
		t.Errorf("orden incorrecto:\n%s", s)
	}
	left, _ := filepath.Glob(root + "/var/cache/sps/dl-*")
	if len(left) != 0 {
		t.Errorf("quedaron temporales: %v", left)
	}
}

func TestInstallDeclinedDownloadsNothing(t *testing.T) {
	var h int32
	m := pkgMirror(t, "GOOD", &h)
	root := t.TempDir()
	e, _, _ := repoEnv(t, root, func(string) bool { return false }, m.URL)
	if err := e.RunRepo(context.Background(), &cli.Command{Op: 'S', Targets: []string{"alfa"}}, root); err == nil {
		t.Fatal("debió cancelarse")
	}
	if h != 0 {
		t.Fatalf("bajó %d archivos tras decir que no", h)
	}
}

func TestInstallRedownloadsFromNextMirrorWhenEngineRejects(t *testing.T) {
	var h1, h2 int32
	bad := pkgMirror(t, "EVIL", &h1) // mismo tamaño que el índice, contenido alterado: lo detecta el motor, no la CLI
	good := pkgMirror(t, "GOOD", &h2)
	root := t.TempDir()
	e, out, errb := repoEnv(t, root, nil, bad.URL, good.URL)
	if err := e.RunRepo(context.Background(), &cli.Command{Op: 'S', SysUpgrade: true}, root); err != nil {
		t.Fatalf("%v\n%s%s", err, out, errb)
	}
	if h1 != 4 || h2 != 4 {
		t.Fatalf("peticiones: mala=%d buena=%d (esperaba 4 y 4: .sps y .sig de dos paquetes)", h1, h2)
	}
	if !strings.Contains(errb.String(), "advertencia: mirror "+bad.URL) || !strings.Contains(errb.String(), "SHA-256 distinto") {
		t.Errorf("no avisó de la mirror mala:\n%s", errb)
	}
	if !strings.Contains(out.String(), "(2/2) instalando beta") {
		t.Errorf("no terminó la transacción:\n%s", out)
	}
}

func TestInstallAllMirrorsBad(t *testing.T) {
	var h int32
	bad := pkgMirror(t, "EVIL", &h)
	root := t.TempDir()
	e, out, errb := repoEnv(t, root, nil, bad.URL)
	err := e.RunRepo(context.Background(), &cli.Command{Op: 'S', SysUpgrade: true}, root)
	if err == nil || !strings.Contains(err.Error(), "alfa") {
		t.Fatalf("debió fallar nombrando el paquete: %v\n%s%s", err, out, errb)
	}
	if strings.Contains(out.String(), "instalando") {
		t.Errorf("instaló algo pese a todo:\n%s", out)
	}
}

func TestRendererKeepsMakepkgStyleForBuild(t *testing.T) {
	var out, errb bytes.Buffer
	e := Env{UI: ui.NewPlain(&out, &errb)}
	r := e.renderer(&cli.Command{Op: 'B'}, 0)
	r(engine.Event{T: "section", Msg: "Construyendo paquete desde /x"})
	r(engine.Event{T: "step", Msg: "Paquete: /o/a.sps"})
	r(engine.Event{T: "info", Msg: "SHA-256: abc"})
	if out.String() != ":: Construyendo paquete desde /x\n==> Paquete: /o/a.sps\n SHA-256: abc\n" {
		t.Fatalf("%q", out.String())
	}
}

func TestRendererRemove(t *testing.T) {
	var out, errb bytes.Buffer
	e := Env{UI: ui.NewPlain(&out, &errb)}
	r := e.renderer(&cli.Command{Op: 'R'}, 2)
	r(engine.Event{T: "step", Msg: "uno eliminado (datos de usuario conservados)"})
	r(engine.Event{T: "step", Msg: "dos eliminado (datos de usuario conservados)"})
	s := out.String()
	if !strings.Contains(s, "(1/2) eliminando uno") || !strings.Contains(s, "(2/2) eliminando dos") {
		t.Fatalf("%s", s)
	}
}

func TestRenderPkgQueryUnchanged(t *testing.T) {
	var out, errb bytes.Buffer
	e := Env{UI: ui.NewPlain(&out, &errb)}
	r := e.renderer(&cli.Command{Op: 'Q'}, 0)
	r(engine.Event{T: "pkg", ID: "sps", Version: "0.3.1"})
	if out.String() != "sps 0.3.1\n" {
		t.Fatalf("%q", out.String())
	}
}

func runCatalog(t *testing.T, args ...string) (string, error) {
	t.Helper()
	root := t.TempDir()
	env, out, _ := repoEnv(t, root, nil, "http://unused.invalid")
	c, err := cli.Parse(args)
	if err != nil {
		t.Fatal(err)
	}
	err = env.RunRepo(context.Background(), c, root)
	return out.String(), err
}

func TestCatalogSearchListsLikePacman(t *testing.T) {
	out, err := runCatalog(t, "-Ss", "a")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"main/alfa 2.0\n", "main/beta 1.5 [tool] [instalado]\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("falta %q en:\n%s", want, out)
		}
	}
}

func TestCatalogQuietPrintsOnlyNames(t *testing.T) {
	for _, args := range [][]string{{"-Ssq", "a"}, {"-Sq"}} {
		out, err := runCatalog(t, args...)
		if err != nil || out != "alfa\nbeta\n" {
			t.Errorf("%v: %q, %v", args, out, err)
		}
	}
}

func TestCatalogInfoShowsDetails(t *testing.T) {
	out, err := runCatalog(t, "-Si", "beta")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Nombre                 : beta", "Versión                : 1.5", "Tipo                   : tool",
		"Depende de             : libx>=1.0  liby", "Instalado              : sí (1.0)"} {
		if !strings.Contains(out, want) {
			t.Errorf("falta %q en:\n%s", want, out)
		}
	}
}

func TestCatalogNoMatchAndBadUsage(t *testing.T) {
	if _, err := runCatalog(t, "-Ss", "nada"); err == nil || !strings.Contains(err.Error(), "ningún paquete coincide") {
		t.Errorf("sin resultados debe fallar como pacman: %v", err)
	}
	if _, err := runCatalog(t, "-Si"); err == nil {
		t.Error("-Si sin paquete debe fallar")
	}
}

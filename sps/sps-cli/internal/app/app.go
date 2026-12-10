// Package app traduce una orden de la CLI (estilo pacman) a una llamada al motor y presenta sus eventos.
package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Open-Cosmic-Project/Pkg/sps/internal/cli"
	"github.com/Open-Cosmic-Project/Pkg/sps/internal/engine"
	"github.com/Open-Cosmic-Project/Pkg/sps/internal/ui"
)

type Env struct {
	Engine  string
	UI      *ui.UI
	Stderr  io.Writer
	Confirm func(prompt string) bool // nil = siempre sí (--noconfirm)
	HTTP    *http.Client             // nil = cliente por defecto (60 s de límite); las pruebas inyectan uno propio
}

// Args convierte la orden en argumentos del motor. Devuelve (nil, error) si la orden aún no existe.
func Args(c *cli.Command, root string) ([]string, error) {
	switch c.Op {
	case 'B':
		if len(c.Targets) != 1 {
			return nil, errors.New("-B necesita exactamente un directorio")
		}
		out := c.Output
		if out == "" {
			out = "."
		}
		a := []string{"build", "--src", c.Targets[0], "--out", out}
		if c.Key != "" {
			a = append(a, "--key", c.Key)
		}
		if c.PassEnv != "" {
			a = append(a, "--passphrase-env", c.PassEnv)
		}
		return a, nil
	case 'U':
		if len(c.Targets) == 0 {
			return nil, errors.New("-U necesita al menos un archivo .sps")
		}
		a := []string{"install", "--root", root}
		if c.Keys != "" {
			a = append(a, "--keys", c.Keys)
		}
		if c.AllowUnsigned {
			a = append(a, "--allow-unsigned")
		}
		return append(a, append([]string{"--"}, c.Targets...)...), nil
	case 'R':
		if len(c.Targets) == 0 {
			return nil, errors.New("-R necesita al menos un id de paquete")
		}
		return append([]string{"remove", "--root", root, "--"}, c.Targets...), nil
	case 'Q':
		a := []string{"query", "--root", root}
		if c.List {
			a = append(a, "--list")
		}
		return append(a, append([]string{"--"}, c.Targets...)...), nil
	case 'S':
		return nil, errors.New("interno: -S se ejecuta con RunRepo, no con un único subcomando del motor")
	}
	return nil, fmt.Errorf("operación no soportada: -%c", c.Op)
}

// soloRefrescar: ¿es exactamente "sps -Sy"? (sin paquetes, sin -u/-s/-i/-q)
func soloRefrescar(c *cli.Command) bool {
	return c.Op == 'S' && c.Refresh && len(c.Targets) == 0 && !c.SysUpgrade && !c.Search && !c.Info && !c.Quiet
}

func (e Env) Run(c *cli.Command, root string) error {
	if soloRefrescar(c) {
		return e.SyncAll(context.Background(), c, root)
	}
	if c.Op == 'S' {
		return e.RunRepo(context.Background(), c, root)
	}
	args, err := Args(c, root)
	if err != nil {
		return err
	}
	if c.Op == 'R' && e.Confirm != nil && !e.Confirm(fmt.Sprintf("¿Eliminar %s? (los datos de usuario se conservan)", strings.Join(c.Targets, ", "))) {
		return errors.New("cancelado")
	}
	return engine.Run(context.Background(), e.Engine, args, e.Stderr, func(ev engine.Event) { e.render(c, ev) })
}

func (e Env) render(c *cli.Command, ev engine.Event) {
	switch ev.T {
	case "section":
		e.UI.Section("%s", ev.Msg)
	case "step":
		e.UI.Step("%s", ev.Msg)
	case "info":
		e.UI.Info("%s", ev.Msg)
	case "warn":
		e.UI.Warn("%s", ev.Msg)
	case "pkg":
		switch {
		case len(ev.Files) > 0 || (c.List && ev.Files != nil):
			for _, f := range ev.Files {
				e.UI.Raw("%s %s", ev.ID, f)
			}
		case c.Quiet:
			e.UI.Raw("%s", ev.ID)
		case c.Info:
			when := time.Unix(int64(ev.InstalledUnix), 0).UTC().Format(time.RFC3339)
			e.UI.Info("Nombre         : %s\n Versión        : %s\n Arquitectura   : %s\n Instalado      : %s\n Firmado por    : %s\n SHA-256 .sps   : %s",
				ev.ID, ev.Version, ev.Arch, when, ev.Signer, ev.ArchiveSHA256)
		default:
			e.UI.Raw("%s %s", ev.ID, ev.Version)
		}
	}
}

// Root decide la raíz: --root, luego SPS_ROOT, luego "/".
func Root(c *cli.Command) string {
	if c.Root != "" {
		return c.Root
	}
	if r := os.Getenv("SPS_ROOT"); r != "" {
		return r
	}
	return "/"
}

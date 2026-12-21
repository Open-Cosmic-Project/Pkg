package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"

	"github.com/Open-Cosmic-Project/Pkg/sps/internal/cli"
	"github.com/Open-Cosmic-Project/Pkg/sps/internal/engine"
)

var fileRe = regexp.MustCompile(`^[A-Za-z0-9_+-][A-Za-z0-9._+-]*\.sps$`)

// kindDir es la carpeta de la mirror para cada tipo de paquete: pkg/<canal>/<repo>/<arch>/<carpeta>/.
// Solo decide DÓNDE descargar; el tipo que manda es el del manifiesto firmado y el motor comprueba que coincida.
func kindDir(kind string) (string, error) {
	switch kind {
	case "app":
		return "apps", nil
	case "tool":
		return "tools", nil
	case "library":
		return "libs", nil
	}
	return "", fmt.Errorf("tipo de paquete desconocido %q", kind)
}

// RunRepo implementa -S <paquetes>, -Sy <paquetes>, -Su y -Syu.
// Flujo: (-y: sincronizar) -> el motor planifica desde los índices ya verificados -> se confirma -> se descargan
// los .sps y sus firmas a un directorio privado -> el motor verifica todo y solo entonces instala.
// Esta capa solo mueve bytes: nunca decide qué es de confianza.
func (e Env) RunRepo(ctx context.Context, c *cli.Command, root string) error {
	if c.Search || c.Info || c.Quiet {
		return errors.New("-Ss, -Si y -Sq (buscar/consultar el repositorio) llegan con la base SQLite del catálogo")
	}
	if len(c.Targets) == 0 && !c.SysUpgrade {
		return errors.New("-S necesita al menos un paquete (o -u para actualizar todo)")
	}
	if c.Refresh {
		if err := e.SyncAll(ctx, c, root); err != nil {
			return err
		}
	}
	cfg, err := LoadConfig(root)
	if err != nil {
		return err
	}
	if len(cfg.Servers) == 0 {
		return fmt.Errorf("no hay servidores en %s", filepath.Join(root, "etc/sps.d/mirrorlist"))
	}
	// 1. Plan.
	pa := []string{"plan", "--root", root}
	for _, r := range cfg.Repos {
		pa = append(pa, "--repo", r)
	}
	if c.RepoKeys != "" {
		pa = append(pa, "--repo-keys", c.RepoKeys)
	}
	if c.SysUpgrade {
		pa = append(pa, "--upgrade")
	}
	pa = append(pa, append([]string{"--"}, c.Targets...)...)
	var plan []engine.Event
	err = engine.Run(ctx, e.Engine, pa, e.Stderr, func(ev engine.Event) {
		if ev.T == "plan" {
			plan = append(plan, ev)
		} else {
			e.render(c, ev)
		}
	})
	if err != nil {
		return err
	}
	if len(plan) == 0 {
		e.UI.Info("no hay nada que hacer")
		return nil
	}
	var total uint64
	e.UI.Section("Paquetes a instalar (%d)", len(plan))
	for _, p := range plan {
		old := ""
		if p.Installed != "" {
			old = " (instalado: " + p.Installed + ")"
		}
		if _, err := kindDir(p.PackageKind); err != nil || !fileRe.MatchString(p.File) || p.Size == 0 {
			return fmt.Errorf("el motor devolvió un plan no válido para %s", p.ID)
		}
		tipo := ""
		if p.PackageKind != "app" {
			tipo = " [" + p.PackageKind + "]"
		}
		e.UI.Raw("  %s/%s %s%s%s", p.Repo, p.ID, p.Version, tipo, old)
		total += p.Size
	}
	e.UI.Info("Descarga: %.1f KiB", float64(total)/1024)
	if e.Confirm != nil && !e.Confirm("¿Continuar con la instalación?") {
		return errors.New("cancelado")
	}
	// 2. Descarga + instalación, repositorio por repositorio.
	cache := filepath.Join(root, "var/cache/sps")
	if err := os.MkdirAll(cache, 0o755); err != nil {
		return err
	}
	for _, repo := range cfg.Repos {
		var mine []engine.Event
		for _, p := range plan {
			if p.Repo == repo {
				mine = append(mine, p)
			}
		}
		if len(mine) == 0 {
			continue
		}
		if err := e.installFromRepo(ctx, c, root, cache, cfg, repo, mine); err != nil {
			return err
		}
	}
	return nil
}

// installFromRepo instala cada paquete probando las mirrors en orden: se descarga de una mirror y SE LE PIDE AL MOTOR
// que verifique e instale; si la descarga o la verificación fallan (mirror caída, archivo alterado, firma mala),
// se pasa a la siguiente. Solo el motor decide si un paquete es válido.
func (e Env) installFromRepo(ctx context.Context, c *cli.Command, root, cache string, cfg Config, repo string, items []engine.Event) error {
	hc := e.httpClient()
	for _, it := range items {
		var last error
		done := false
		for _, s := range cfg.Servers {
			err := func() error {
				tmp, err := os.MkdirTemp(cache, "dl-") // 0700; se borra siempre
				if err != nil {
					return err
				}
				defer os.RemoveAll(tmp)
				e.UI.Step("Descargando %s", it.File)
				kd, err := kindDir(it.PackageKind)
				if err != nil {
					return err
				}
				base := fmt.Sprintf("%s/pkg/%s/%s/%s/%s", s, cfg.Channel, repo, cfg.Arch, kd)
				// El tope es el tamaño que declara el índice firmado: una mirror no puede mandarnos más.
				b, err := fetch(ctx, hc, base+"/"+it.File, int64(it.Size))
				if err != nil {
					return err
				}
				if uint64(len(b)) != it.Size {
					return fmt.Errorf("tamaño %d distinto del índice (%d)", len(b), it.Size)
				}
				sg, err := fetch(ctx, hc, base+"/"+it.File+".sig", maxSigBytes)
				if err != nil {
					return err
				}
				if err := os.WriteFile(filepath.Join(tmp, it.File), b, 0o600); err != nil {
					return err
				}
				if err := os.WriteFile(filepath.Join(tmp, it.File+".sig"), sg, 0o600); err != nil {
					return err
				}
				ia := []string{"install-repo", "--root", root, "--repo", repo, "--src", tmp}
				if c.RepoKeys != "" {
					ia = append(ia, "--repo-keys", c.RepoKeys)
				}
				if c.Keys != "" {
					ia = append(ia, "--keys", c.Keys)
				}
				ia = append(ia, "--", it.ID+"="+it.Version)
				return engine.Run(ctx, e.Engine, ia, e.Stderr, func(ev engine.Event) { e.render(c, ev) })
			}()
			if err == nil {
				done = true
				break
			}
			last = err
			e.UI.Warn("mirror %s: %v", s, err)
		}
		if !done {
			return fmt.Errorf("no se pudo instalar %s %s: %v", it.ID, it.Version, last)
		}
	}
	return nil
}

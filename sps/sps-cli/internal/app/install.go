package app

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Open-Cosmic-Project/Pkg/sps/internal/cli"
	"github.com/Open-Cosmic-Project/Pkg/sps/internal/engine"
	"github.com/Open-Cosmic-Project/Pkg/sps/internal/ui"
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

// RunRepo implementa -S <paquetes>, -Sy <paquetes>, -Su y -Syu, con la salida de pacman.
// Flujo: (-y: sincronizar) -> el motor planifica desde los índices ya verificados -> se confirma -> se descargan
// los .sps y sus firmas a un directorio privado -> el motor verifica todo y solo entonces instala.
// Esta capa solo mueve bytes: nunca decide qué es de confianza.
func (e Env) RunRepo(ctx context.Context, c *cli.Command, root string) error {
	if c.Search || c.Info || c.Quiet {
		return e.RunCatalog(ctx, c, root)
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
	if c.SysUpgrade {
		e.UI.Section("Iniciando actualización completa del sistema...")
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
	show := e.renderer(c, 0)
	err = engine.Run(ctx, e.Engine, pa, e.Stderr, func(ev engine.Event) {
		if ev.T == "plan" {
			plan = append(plan, ev)
		} else {
			show(ev)
		}
	})
	if err != nil {
		return err
	}
	if len(plan) == 0 {
		e.UI.Info("no hay nada que hacer")
		return nil
	}
	for _, p := range plan {
		if _, err := kindDir(p.PackageKind); err != nil || !fileRe.MatchString(p.File) || p.Size == 0 {
			return fmt.Errorf("el motor devolvió un plan no válido para %s", p.ID)
		}
	}
	e.printPlan(plan)
	if e.Confirm != nil && !e.Confirm("¿Continuar con la instalación?") {
		return errors.New("cancelado")
	}
	cache := filepath.Join(root, "var/cache/sps")
	if err := os.MkdirAll(cache, 0o755); err != nil {
		return err
	}
	return e.installPlan(ctx, c, root, cache, cfg, plan)
}

// printPlan muestra qué se va a instalar: una lista de paquetes, o una tabla con versión antigua y nueva
// si alguno es una actualización, y el tamaño total de la descarga.
func (e Env) printPlan(plan []engine.Event) {
	var total uint64
	upgrade := false
	for _, p := range plan {
		total += p.Size
		if p.Installed != "" {
			upgrade = true
		}
	}
	tag := func(p engine.Event) string {
		if p.PackageKind != "app" {
			return " [" + p.PackageKind + "]"
		}
		return ""
	}
	e.UI.Raw("")
	if upgrade {
		rows := [][]string{{"Paquete", "Versión antigua", "Versión nueva", "Tamaño de la descarga"}}
		for _, p := range plan {
			rows = append(rows, []string{p.Repo + "/" + p.ID + tag(p), p.Installed, p.Version, ui.Size(p.Size)})
		}
		w := make([]int, 4)
		for _, r := range rows {
			for i, c := range r {
				w[i] = max(w[i], len([]rune(c)))
			}
		}
		for i, r := range rows {
			line := fmt.Sprintf("%-*s  %-*s  %-*s  %*s", w[0], r[0], w[1], r[1], w[2], r[2], w[3], r[3])
			if i == 0 {
				line = e.UI.Bold(line)
			}
			e.UI.Raw("%s", line)
		}
	} else {
		items := make([]string, len(plan))
		for i, p := range plan {
			items[i] = p.ID + "-" + p.Version + tag(p)
		}
		e.UI.List(fmt.Sprintf("Paquetes (%d)", len(plan)), items)
	}
	e.UI.Raw("")
	e.UI.Raw("%s  %s", e.UI.Bold("Tamaño total de la descarga:"), ui.SizeTotal(total))
	e.UI.Raw("")
}

// installPlan descarga todo (probando las mirrors en orden) y luego instala paquete a paquete. Si el motor rechaza
// lo que bajó una mirror (archivo alterado, firma mala), ese paquete se vuelve a bajar de la siguiente.
// Solo el motor decide si un paquete es válido.
func (e Env) installPlan(ctx context.Context, c *cli.Command, root, cache string, cfg Config, plan []engine.Event) error {
	tmp, err := os.MkdirTemp(cache, "dl-") // 0700; se borra siempre
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	hc := e.httpClient()
	nameW := 0
	for _, p := range plan {
		nameW = max(nameW, len([]rune(strings.TrimSuffix(p.File, ".sps"))))
	}
	nameW = min(nameW, 40)

	e.UI.Section("Obteniendo los paquetes...")
	used := make([]int, len(plan))
	for i, p := range plan {
		s, err := e.download(ctx, hc, cfg, p, tmp, 0, nameW)
		if err != nil {
			return fmt.Errorf("no se pudo descargar %s %s: %v", p.ID, p.Version, err)
		}
		used[i] = s
	}

	e.UI.Section("Procesando los cambios de los paquetes...")
	show := e.renderer(c, len(plan))
	for i, p := range plan {
		s := used[i]
		for {
			ia := []string{"install-repo", "--root", root, "--repo", p.Repo, "--src", tmp}
			if c.RepoKeys != "" {
				ia = append(ia, "--repo-keys", c.RepoKeys)
			}
			if c.Keys != "" {
				ia = append(ia, "--keys", c.Keys)
			}
			ia = append(ia, "--", p.ID+"="+p.Version)
			err := engine.Run(ctx, e.Engine, ia, e.Stderr, show)
			if err == nil {
				break
			}
			e.UI.Warn("mirror %s: %v", cfg.Servers[s], err)
			if s+1 >= len(cfg.Servers) {
				return fmt.Errorf("no se pudo instalar %s %s: %v", p.ID, p.Version, err)
			}
			if s, err = e.download(ctx, hc, cfg, p, tmp, s+1, nameW); err != nil {
				return fmt.Errorf("no se pudo instalar %s %s: %v", p.ID, p.Version, err)
			}
		}
	}
	return nil
}

// download baja el .sps y su .sig de la primera mirror que responda bien, empezando por la número from, a dir.
// Devuelve el índice de la mirror usada.
func (e Env) download(ctx context.Context, hc *http.Client, cfg Config, p engine.Event, dir string, from, nameW int) (int, error) {
	kd, err := kindDir(p.PackageKind)
	if err != nil {
		return 0, err
	}
	var last error
	for i := from; i < len(cfg.Servers); i++ {
		s := cfg.Servers[i]
		base := fmt.Sprintf("%s/pkg/%s/%s/%s/%s", s, cfg.Channel, p.Repo, cfg.Arch, kd)
		dl := e.UI.NewDownload(strings.TrimSuffix(p.File, ".sps"), nameW)
		// El tope es el tamaño que declara el índice firmado: una mirror no puede mandarnos más.
		b, err := fetchP(ctx, hc, base+"/"+p.File, int64(p.Size), dl.Update)
		if err == nil && uint64(len(b)) != p.Size {
			err = fmt.Errorf("tamaño %d distinto del índice (%d)", len(b), p.Size)
		}
		var sg []byte
		if err == nil {
			sg, err = fetch(ctx, hc, base+"/"+p.File+".sig", maxSigBytes)
		}
		if err == nil {
			if err = os.WriteFile(filepath.Join(dir, p.File), b, 0o600); err == nil {
				err = os.WriteFile(filepath.Join(dir, p.File+".sig"), sg, 0o600)
			}
		}
		if err != nil {
			dl.Abort()
			e.UI.Warn("mirror %s: %v", s, err)
			last = err
			continue
		}
		dl.Finish(int64(len(b)))
		return i, nil
	}
	if last == nil {
		last = errors.New("no hay más mirrors")
	}
	return 0, last
}

// RunCatalog implementa -Ss <texto>, -Si <paquete> y -Sq (solo nombres; sin -s ni -i lista todo el catálogo).
// Solo lee los índices ya sincronizados: el motor los vuelve a verificar y la CLI únicamente da formato.
func (e Env) RunCatalog(ctx context.Context, c *cli.Command, root string) error {
	if c.Info && c.Search {
		return errors.New("-Ss y -Si no se pueden combinar")
	}
	if c.Info && len(c.Targets) == 0 {
		return errors.New("-Si necesita al menos un paquete")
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
	pa := []string{"catalog", "--root", root}
	for _, r := range cfg.Repos {
		pa = append(pa, "--repo", r)
	}
	if c.RepoKeys != "" {
		pa = append(pa, "--repo-keys", c.RepoKeys)
	}
	if c.Info {
		pa = append(pa, "--info")
	}
	pa = append(pa, append([]string{"--"}, c.Targets...)...)
	found := 0
	show := e.renderer(c, 0)
	err = engine.Run(ctx, e.Engine, pa, e.Stderr, func(ev engine.Event) {
		if ev.T != "cat" {
			show(ev)
			return
		}
		found++
		switch {
		case c.Quiet:
			e.UI.Raw("%s", ev.ID)
		case c.Info:
			deps := "ninguna"
			if len(ev.Dependencies) > 0 {
				deps = strings.Join(ev.Dependencies, "  ")
			}
			state := "no"
			if ev.Installed != "" {
				state = "sí (" + ev.Installed + ")"
			}
			for _, kv := range [][2]string{{"Repositorio", ev.Repo}, {"Nombre", ev.ID}, {"Versión", ev.Version}, {"Tipo", ev.PackageKind},
				{"Depende de", deps}, {"Tamaño de la descarga", ui.Size(ev.Size)}, {"Desarrollador", ev.Developer}, {"Instalado", state}} {
				e.UI.Raw("%-22s : %s", kv[0], kv[1])
			}
			e.UI.Raw("")
		default:
			line := fmt.Sprintf("%s/%s %s", ev.Repo, e.UI.Bold(ev.ID), ev.Version)
			if ev.PackageKind != "app" {
				line += " [" + ev.PackageKind + "]"
			}
			if ev.Installed != "" {
				line += " [instalado]"
			}
			e.UI.Raw("%s", line)
		}
	})
	if err != nil {
		return err
	}
	if found == 0 && !c.Info {
		return errors.New("ningún paquete coincide")
	}
	return nil
}

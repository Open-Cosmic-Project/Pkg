package app

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/Open-Cosmic-Project/Pkg/sps/internal/cli"
	"github.com/Open-Cosmic-Project/Pkg/sps/internal/engine"
)

// Límites de descarga: una mirror no es de confianza y no puede llenarnos el disco ni la RAM.
const (
	maxIndexBytes = 8 << 20  // index.json
	maxSigBytes   = 64 << 10 // index.json.sig
)

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)

// Config es lo que sps lee de <root>/etc/sps.d/: sps.conf (Channel, Arch, Repos) y mirrorlist (Server = URL).
type Config struct {
	Servers []string
	Channel string
	Arch    string
	Repos   []string
}

// parsePairs lee líneas "clave = valor" (comentarios con #; la clave en minúsculas). Un archivo ausente no es error.
func parsePairs(path string) ([][2]string, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out [][2]string
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		l, _, _ := strings.Cut(sc.Text(), "#")
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			return nil, fmt.Errorf("%s:%d: se esperaba 'clave = valor'", path, n)
		}
		out = append(out, [2]string{strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)})
	}
	return out, sc.Err()
}

func detectArch() (string, error) {
	switch runtime.GOARCH {
	case "arm64", "riscv64":
		return runtime.GOARCH, nil
	}
	return "", fmt.Errorf("no se puede deducir la arquitectura del repositorio desde %s; defina Arch en sps.conf", runtime.GOARCH)
}

func LoadConfig(root string) (Config, error) {
	var cfg Config
	confPath := filepath.Join(root, "etc/sps.d/sps.conf")
	pairs, err := parsePairs(confPath)
	if err != nil {
		return cfg, err
	}
	for _, p := range pairs {
		switch p[0] {
		case "channel":
			cfg.Channel = p[1]
		case "arch":
			cfg.Arch = p[1]
		case "repos":
			cfg.Repos = strings.Fields(p[1])
		default:
			return cfg, fmt.Errorf("%s: clave desconocida '%s'", confPath, p[0])
		}
	}
	if cfg.Channel == "" {
		return cfg, fmt.Errorf("falta 'Channel = <canal>' en %s (nebula, pulsar, quasar, singularity o eventhorizon)", confPath)
	}
	if cfg.Arch == "" {
		if cfg.Arch, err = detectArch(); err != nil {
			return cfg, err
		}
	}
	if len(cfg.Repos) == 0 {
		cfg.Repos = []string{"main"}
	}
	// Estos valores acaban en una URL y en rutas: solo el alfabeto de mirror-publish.sh.
	for _, v := range append([]string{cfg.Channel, cfg.Arch}, cfg.Repos...) {
		if !nameRe.MatchString(v) {
			return cfg, fmt.Errorf("%s: valor no válido '%s' (minúsculas, dígitos, . _ -)", confPath, v)
		}
	}
	mlPath := filepath.Join(root, "etc/sps.d/mirrorlist")
	mp, err := parsePairs(mlPath)
	if err != nil {
		return cfg, err
	}
	for _, p := range mp {
		if p[0] != "server" {
			return cfg, fmt.Errorf("%s: clave desconocida '%s' (solo 'Server = URL')", mlPath, p[0])
		}
		u, err := url.Parse(p[1])
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
			return cfg, fmt.Errorf("%s: URL de mirror no válida '%s'", mlPath, p[1])
		}
		cfg.Servers = append(cfg.Servers, strings.TrimRight(p[1], "/"))
	}
	return cfg, nil
}

func (e Env) httpClient() *http.Client {
	if e.HTTP != nil {
		return e.HTTP
	}
	return &http.Client{Timeout: 60 * time.Second}
}

// fetch descarga una URL con tope de tamaño. Cualquier cosa distinta de HTTP 200 es error.
func fetch(ctx context.Context, hc *http.Client, u string, max int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "sps")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("respuesta demasiado grande (más de %d bytes)", max)
	}
	return b, nil
}

// SyncAll implementa "sps -Sy": por cada repositorio configurado, descarga el índice y su firma a un directorio
// temporal privado y deja que el motor decida. Si una mirror falla (red, firma, caducidad, rollback) se prueba la
// siguiente. Esta capa nunca guarda nada en el estado local: eso solo lo hace el motor tras verificar.
func (e Env) SyncAll(ctx context.Context, c *cli.Command, root string) error {
	cfg, err := LoadConfig(root)
	if err != nil {
		return err
	}
	if len(cfg.Servers) == 0 {
		return fmt.Errorf("no hay servidores en %s", filepath.Join(root, "etc/sps.d/mirrorlist"))
	}
	cache := filepath.Join(root, "var/cache/sps")
	if err := os.MkdirAll(cache, 0o755); err != nil {
		return err
	}
	var failed []string
	for _, repo := range cfg.Repos {
		e.UI.Section("Sincronizando %s (canal %s, %s)", repo, cfg.Channel, cfg.Arch)
		if err := e.syncRepo(ctx, c, root, cache, cfg, repo); err != nil {
			e.UI.Error("%s: %v", repo, err)
			failed = append(failed, repo)
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("no se pudo sincronizar: %s", strings.Join(failed, ", "))
	}
	return nil
}

func (e Env) syncRepo(ctx context.Context, c *cli.Command, root, cache string, cfg Config, repo string) error {
	hc := e.httpClient()
	for _, s := range cfg.Servers {
		base := fmt.Sprintf("%s/pkg/%s/%s/%s", s, cfg.Channel, repo, cfg.Arch)
		err := func() error {
			tmp, err := os.MkdirTemp(cache, "sync-") // 0700, y se borra siempre
			if err != nil {
				return err
			}
			defer os.RemoveAll(tmp)
			for _, f := range []struct {
				name string
				max  int64
			}{{"index.json", maxIndexBytes}, {"index.json.sig", maxSigBytes}} {
				b, err := fetch(ctx, hc, base+"/"+f.name, f.max)
				if err != nil {
					return fmt.Errorf("%s: %w", f.name, err)
				}
				if err := os.WriteFile(filepath.Join(tmp, f.name), b, 0o600); err != nil {
					return err
				}
			}
			args := []string{"sync", "--root", root, "--repo", repo, "--src", tmp}
			if c.RepoKeys != "" {
				args = append(args, "--repo-keys", c.RepoKeys)
			}
			return engine.Run(ctx, e.Engine, args, e.Stderr, func(ev engine.Event) { e.render(c, ev) })
		}()
		if err == nil {
			return nil
		}
		e.UI.Warn("mirror %s: %v", s, err)
	}
	return errors.New("ninguna mirror sirvió un índice válido")
}

// Package engine ejecuta el motor de SPS (sps-engine, en Rust) como subproceso y traduce sus eventos JSON.
// La CLI no verifica firmas ni toca paquetes: todo lo que decide confianza ocurre en el motor.
package engine

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
)

// Event es una línea de la salida --json del motor: {"t":"step","msg":"..."} o {"t":"pkg", ...}.
type Event struct {
	T             string   `json:"t"`
	Msg           string   `json:"msg"`
	ID            string   `json:"id"`
	PackageKind   string   `json:"package_kind"`
	Version       string   `json:"version"`
	Arch          string   `json:"arch"`
	InstalledUnix uint64   `json:"installed_unix"`
	ArchiveSHA256 string   `json:"archive_sha256"`
	Signer        string   `json:"signer"`
	Files         []string `json:"files"`
	Repo          string   `json:"repo"`
	File          string   `json:"file"`
	Size          uint64   `json:"size"`
	Developer     string   `json:"developer"`
	Installed     string   `json:"installed"`
	Dependencies  []string `json:"dependencies"`
}

// Locate busca el motor: $SPS_ENGINE, junto al ejecutable y, por último, /usr/libexec/sps.
// Nunca se busca en $PATH: una CLI que instala software no debe ejecutar un "sps-engine" cualquiera.
func Locate() (string, error) {
	cands := []string{os.Getenv("SPS_ENGINE")}
	if exe, err := os.Executable(); err == nil {
		cands = append(cands, filepath.Join(filepath.Dir(exe), "sps-engine"))
	}
	cands = append(cands, "/usr/libexec/sps/sps-engine")
	for _, c := range cands {
		if c == "" {
			continue
		}
		if st, err := os.Stat(c); err == nil && st.Mode().IsRegular() && st.Mode()&0o111 != 0 {
			return c, nil
		}
	}
	return "", errors.New("no se encuentra sps-engine (defina SPS_ENGINE o instálelo junto a sps)")
}

// Run lanza el motor con --json y entrega cada evento a handle. Devuelve error si el motor falla;
// el mensaje es el del último evento "error", o la salida de error del motor si no emitió ninguno.
func Run(ctx context.Context, bin string, args []string, stderr io.Writer, handle func(Event)) error {
	// --json va justo tras el subcomando: los argumentos finales pueden ir detrás de "--" y no deben tragárselo.
	full := append([]string{}, args[:min(1, len(args))]...)
	full = append(full, "--json")
	if len(args) > 1 {
		full = append(full, args[1:]...)
	}
	cmd := exec.CommandContext(ctx, bin, full...)
	cmd.Stderr = stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	var lastErr string
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 64*1024), 8<<20)
	for sc.Scan() {
		var ev Event
		if json.Unmarshal(sc.Bytes(), &ev) != nil || ev.T == "" {
			handle(Event{T: "warn", Msg: "salida inesperada del motor: " + sc.Text()})
			continue
		}
		if ev.T == "error" {
			lastErr = ev.Msg
			continue
		}
		handle(ev)
	}
	werr := cmd.Wait()
	switch {
	case lastErr != "":
		return errors.New(lastErr)
	case werr != nil:
		return fmt.Errorf("el motor terminó con error: %w", werr)
	}
	return nil
}

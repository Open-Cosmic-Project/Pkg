// sps — CLI de Secure-Package-System (CosmicOS). Solo interfaz: el motor (sps-engine, Rust) hace todo lo delicado.
package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"github.com/Open-Cosmic-Project/Pkg/sps/internal/app"
	"github.com/Open-Cosmic-Project/Pkg/sps/internal/cli"
	"github.com/Open-Cosmic-Project/Pkg/sps/internal/engine"
	"github.com/Open-Cosmic-Project/Pkg/sps/internal/ui"
)

var version = "0.3.0-etapa3"

const usage = `sps — Secure-Package-System de CosmicOS

uso: sps <operación> [opciones] [paquetes]

operaciones:
  -B, --build   <directorio> [-o salida] [--key clave.asc]   construye un .sps (y lo firma con --key)
  -U, --upgrade <archivo.sps>...                             instala .sps locales verificando su firma (<archivo>.sps.sig)
  -R, --remove  <id>...                                      elimina paquetes (los datos de usuario se conservan)
  -Q, --query   [-i|-l|-q] [id]                              consulta los paquetes instalados
  -Sy                                                        refresca los índices firmados (<root>/etc/sps.d/{sps.conf,mirrorlist})
  -S  <id>[=versión]...                                      instala desde el repositorio (verifica índice, hash y firma)
  -Sy <id>...   |   -Su   |   -Syu                            sincroniza primero / actualiza lo instalado / ambas

opciones:
  --root <dir>             raíz alternativa (también SPS_ROOT)          --noconfirm
  --keys <dir>             claves públicas de confianza (por defecto <root>/etc/sps.d/keys)
  --repo-keys <dir>        clave pública del repositorio (por defecto <root>/etc/sps.d/repo-keys)
  --passphrase-env <VAR>   variable de entorno con la frase de la clave secreta
  --allow-unsigned         instala SIN verificar firma (solo desarrollo)
  -h, --help               --version
`

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	u := ui.New()
	c, err := cli.Parse(args)
	if err != nil {
		u.Error("%v", err)
		fmt.Fprint(os.Stderr, "pruebe 'sps --help'\n")
		return 2
	}
	switch {
	case c.Help:
		fmt.Print(usage)
		return 0
	case c.Version:
		fmt.Println("sps", version)
		return 0
	}
	bin, err := engine.Locate()
	if err != nil {
		u.Error("%v", err)
		return 1
	}
	env := app.Env{Engine: bin, UI: u, Stderr: os.Stderr}
	if !c.NoConfirm {
		in := bufio.NewReader(os.Stdin)
		env.Confirm = func(p string) bool {
			fmt.Printf("%s [S/n] ", p)
			l, _ := in.ReadString('\n')
			l = strings.ToLower(strings.TrimSpace(l))
			return l == "" || l == "s" || l == "si" || l == "sí" || l == "y"
		}
	}
	if err := env.Run(c, app.Root(c)); err != nil {
		u.Error("%v", err)
		return 1
	}
	return 0
}

// Package cli interpreta la sintaxis estilo pacman de sps: -S, -Syu, -U, -R, -Q, -B, -I.
package cli

import (
	"fmt"
	"strings"
)

type Command struct {
	Op            byte // 'S' 'U' 'R' 'Q' 'B' ('I' se normaliza a 'S')
	Refresh       bool // -y
	SysUpgrade    bool // -u
	Search        bool // -s
	Info          bool // -i
	List          bool // -l
	Quiet         bool // -q
	Root          string
	Output        string
	AllowUnsigned bool
	Key           string // clave secreta para firmar (-B)
	Keys          string // directorio de claves de confianza (-U)
	RepoKeys      string // directorio con la clave pública del repositorio (-S); por defecto <root>/etc/sps.d/repo-keys
	PassEnv       string // nombre de la variable de entorno con la frase de paso
	NoConfirm     bool
	Help, Version bool
	Targets       []string
}

var shortOps = map[rune]byte{'S': 'S', 'I': 'S', 'U': 'U', 'R': 'R', 'Q': 'Q', 'B': 'B'}

// opciones permitidas por operación (letras de -y -u -s -i -l -q)
var allowed = map[byte]string{'S': "yusiq", 'U': "", 'R': "", 'Q': "ilsq", 'B': ""}

func Parse(args []string) (*Command, error) {
	c := &Command{}
	setOp := func(op byte) error {
		if c.Op != 0 && c.Op != op {
			return fmt.Errorf("solo se permite una operación (-%c y -%c)", c.Op, op)
		}
		c.Op = op
		return nil
	}
	flag := func(r rune) bool {
		switch r {
		case 'y':
			c.Refresh = true
		case 'u':
			c.SysUpgrade = true
		case 's':
			c.Search = true
		case 'i':
			c.Info = true
		case 'l':
			c.List = true
		case 'q':
			c.Quiet = true
		default:
			return false
		}
		return true
	}
	var used []rune
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			c.Targets = append(c.Targets, args[i+1:]...)
			i = len(args)
		case strings.HasPrefix(a, "--"):
			name, val, hasVal := strings.Cut(a[2:], "=")
			need := func() (string, error) {
				if hasVal {
					return val, nil
				}
				if i+1 >= len(args) {
					return "", fmt.Errorf("--%s necesita un valor", name)
				}
				i++
				return args[i], nil
			}
			var err error
			switch name {
			case "sync", "install":
				err = setOp('S')
			case "upgrade":
				err = setOp('U')
			case "remove":
				err = setOp('R')
			case "query":
				err = setOp('Q')
			case "build":
				err = setOp('B')
			case "refresh":
				c.Refresh, used = true, append(used, 'y')
			case "sysupgrade":
				c.SysUpgrade, used = true, append(used, 'u')
			case "search":
				c.Search, used = true, append(used, 's')
			case "info":
				c.Info, used = true, append(used, 'i')
			case "list":
				c.List, used = true, append(used, 'l')
			case "quiet":
				c.Quiet, used = true, append(used, 'q')
			case "root":
				c.Root, err = need()
			case "output":
				c.Output, err = need()
			case "key":
				c.Key, err = need()
			case "keys":
				c.Keys, err = need()
			case "repo-keys":
				c.RepoKeys, err = need()
			case "passphrase-env":
				c.PassEnv, err = need()
			case "allow-unsigned":
				c.AllowUnsigned = true
			case "noconfirm":
				c.NoConfirm = true
			case "help":
				c.Help = true
			case "version":
				c.Version = true
			default:
				err = fmt.Errorf("opción desconocida: --%s", name)
			}
			if err != nil {
				return nil, err
			}
		case len(a) > 1 && a[0] == '-':
			rs := []rune(a[1:])
			for j, r := range rs {
				if op, ok := shortOps[r]; ok {
					if err := setOp(op); err != nil {
						return nil, err
					}
				} else if r == 'o' {
					if j != len(rs)-1 || i+1 >= len(args) {
						return nil, fmt.Errorf("-o debe ir al final del grupo y llevar un valor")
					}
					i++
					c.Output = args[i]
				} else if r == 'h' {
					c.Help = true
				} else if flag(r) {
					used = append(used, r)
				} else {
					return nil, fmt.Errorf("opción desconocida: -%c", r)
				}
			}
		default:
			c.Targets = append(c.Targets, a)
		}
	}
	if c.Help || c.Version {
		return c, nil
	}
	if c.Op == 0 {
		return nil, fmt.Errorf("falta una operación (-S, -U, -R, -Q o -B)")
	}
	for _, r := range used {
		if !strings.ContainsRune(allowed[c.Op], r) {
			return nil, fmt.Errorf("la opción -%c no es válida con -%c", r, c.Op)
		}
	}
	if c.Output != "" && c.Op != 'B' {
		return nil, fmt.Errorf("-o solo es válido con -B")
	}
	if (c.Key != "" || c.PassEnv != "") && c.Op != 'B' {
		return nil, fmt.Errorf("--key y --passphrase-env solo son válidos con -B")
	}
	if c.Keys != "" && c.Op != 'U' && c.Op != 'S' {
		return nil, fmt.Errorf("--keys solo es válido con -U o -S")
	}
	if c.RepoKeys != "" && c.Op != 'S' {
		return nil, fmt.Errorf("--repo-keys solo es válido con -S")
	}
	return c, nil
}

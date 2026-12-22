// Package ui: salida con color estilo pacman y la barra ILoveCandy.
package ui

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

type UI struct {
	out, err io.Writer
	color    bool
	tty      bool             // stdout es una terminal: las descargas se redibujan
	frame    bool             // alterna C/c de la barra mientras se descarga
	now      func() time.Time // reloj (las pruebas inyectan uno propio)
	cols     func() int       // ancho de la terminal
}

// New activa el color solo si stdout es una terminal y NO_COLOR no está definido.
func New() *UI {
	fi, e := os.Stdout.Stat()
	tty := e == nil && fi.Mode()&os.ModeCharDevice != 0
	return &UI{out: os.Stdout, err: os.Stderr, color: tty && os.Getenv("NO_COLOR") == "", tty: tty, now: time.Now, cols: termCols}
}

// NewPlain para pruebas: sin color.
func NewPlain(out, err io.Writer) *UI {
	return &UI{out: out, err: err, now: time.Now, cols: func() int { return 80 }}
}

func (u *UI) c(code, s string) string {
	if !u.color {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func (u *UI) Section(f string, a ...any) {
	fmt.Fprintf(u.out, "%s %s\n", u.c("1;34", "::"), u.c("1", fmt.Sprintf(f, a...)))
}
func (u *UI) Step(f string, a ...any) {
	fmt.Fprintf(u.out, "%s %s\n", u.c("1;32", "==>"), fmt.Sprintf(f, a...))
}
func (u *UI) Info(f string, a ...any) { fmt.Fprintf(u.out, " %s\n", fmt.Sprintf(f, a...)) }
func (u *UI) Warn(f string, a ...any) {
	fmt.Fprintf(u.err, "%s %s\n", u.c("1;33", "advertencia:"), fmt.Sprintf(f, a...))
}
func (u *UI) Error(f string, a ...any) {
	fmt.Fprintf(u.err, "%s %s\n", u.c("1;31", "error:"), fmt.Sprintf(f, a...))
}

// CandyBar dibuja la barra de progreso ILoveCandy: Pacman se come lo ya descargado y deja los puntos.
func CandyBar(width, pct int, frame bool) string {
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	pos := pct * width / 100
	var b strings.Builder
	b.WriteByte('[')
	for i := 0; i < width; i++ {
		switch {
		case i < pos:
			b.WriteByte('-')
		case i == pos:
			if pct == 100 {
				b.WriteByte('-')
			} else if frame {
				b.WriteByte('C')
			} else {
				b.WriteByte('c')
			}
		case (i-pos)%2 == 1:
			b.WriteByte(' ')
		default:
			b.WriteByte('o')
		}
	}
	b.WriteByte(']')
	return b.String()
}

// Raw imprime sin prefijo ni color: para salidas pensadas para scripts (-Q, -Qq, -Ql), como pacman.
func (u *UI) Raw(f string, a ...any) { fmt.Fprintf(u.out, f+"\n", a...) }

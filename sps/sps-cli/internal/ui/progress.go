package ui

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Download dibuja una línea de descarga como la de pacman con ILoveCandy:
//
//	nombre   3,0 MiB  5,30 MiB/s 00:01 [---------c o o o o] 45%
//
// En una terminal se redibuja mientras baja; si la salida no es una terminal (tuberías, pruebas) solo se
// escribe la línea final.
type Download struct {
	u        *UI
	name     string
	nameW    int
	start    time.Time
	lastDraw time.Time
	drawn    bool
}

func (u *UI) NewDownload(name string, nameW int) *Download {
	return &Download{u: u, name: name, nameW: nameW, start: u.now()}
}

func (u *UI) dlLine(name string, nameW int, size int64, rate float64, el time.Duration, pct int, frame bool) string {
	r := []rune(name)
	if len(r) > nameW {
		r = r[:nameW]
	}
	if size < 0 {
		size = 0
	}
	// El ancho de la barra se calcula con lo que de verdad ocupan las columnas ("1023,9 KiB" ocupa 10, no 8),
	// para que la línea nunca pase del ancho de la terminal: si se pasa, el \r del siguiente redibujo cae en la
	// fila de abajo y deja la línea vieja huérfana.
	prefix := fmt.Sprintf(" %-*s %10s %10s %5s ", nameW, string(r), Size(uint64(size)), Rate(rate), Clock(el))
	suffix := fmt.Sprintf(" %3d%%", pct)
	barW := u.cols() - len([]rune(prefix)) - len(suffix) - 2
	if barW < 10 {
		barW = 10
	}
	return prefix + CandyBar(barW, pct, frame) + suffix
}

// Update se llama con lo descargado hasta ahora y el total (total <= 0 si no se conoce).
func (d *Download) Update(done, total int64) {
	if !d.u.tty {
		return
	}
	now := d.u.now()
	if d.drawn && now.Sub(d.lastDraw) < 100*time.Millisecond {
		return
	}
	d.lastDraw, d.drawn = now, true
	d.u.frame = !d.u.frame
	pct := 0
	if total > 0 {
		pct = int(done * 100 / total)
	}
	el := now.Sub(d.start)
	rate := 0.0
	if el > 0 {
		rate = float64(done) / el.Seconds()
	}
	fmt.Fprintf(d.u.out, "\r%s", d.u.dlLine(d.name, d.nameW, done, rate, el, pct, d.u.frame))
}

// Finish deja la línea final al 100 %.
func (d *Download) Finish(size int64) {
	el := d.u.now().Sub(d.start)
	rate := float64(size)
	if el > 0 {
		rate = float64(size) / el.Seconds()
	}
	line := d.u.dlLine(d.name, d.nameW, size, rate, el, 100, true)
	if d.u.tty && d.drawn {
		fmt.Fprintf(d.u.out, "\r%s\n", line)
	} else {
		fmt.Fprintf(d.u.out, "%s\n", line)
	}
}

// Abort cierra la línea de una descarga que falló, para que lo siguiente no se pegue a ella.
func (d *Download) Abort() {
	if d.u.tty && d.drawn {
		fmt.Fprintln(d.u.out)
	}
}

// Tx imprime una línea de transacción como pacman: "(1/3) instalando foo   [----------] 100%".
func (u *UI) Tx(i, n int, text string) {
	w := len(strconv.Itoa(n))
	label := fmt.Sprintf("(%*d/%d)", w, i, n)
	cols := u.cols()
	textW := cols * 2 / 5
	if textW < 24 {
		textW = 24
	}
	barW := cols - len(label) - 1 - textW - 1 - 5 - 2
	if barW < 10 {
		barW = 10
	}
	fmt.Fprintf(u.out, "%s %-*s %s %3d%%\n", label, textW, text, CandyBar(barW, 100, true), 100)
}

// List imprime "Paquetes (3) a  b  c" ajustando a la anchura de la terminal, con sangría de continuación.
func (u *UI) List(title string, items []string) {
	cols := u.cols()
	indent := strings.Repeat(" ", len([]rune(title))+1)
	line := title
	for _, it := range items {
		if len([]rune(line))+2+len([]rune(it)) > cols && strings.TrimSpace(line) != "" && line != title {
			fmt.Fprintln(u.out, line)
			line = indent + it
			continue
		}
		if line == title {
			line += " " + it
		} else {
			line += "  " + it
		}
	}
	fmt.Fprintln(u.out, line)
}

// Bold pone negrita si hay color.
func (u *UI) Bold(s string) string { return u.c("1", s) }

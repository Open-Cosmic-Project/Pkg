package ui

import (
	"fmt"
	"strings"
	"time"
)

func comma(s string) string { return strings.Replace(s, ".", ",", 1) }

func unitize(v float64, units []string) (float64, string) {
	i := 0
	for v >= 1024 && i < len(units)-1 {
		v /= 1024
		i++
	}
	return v, units[i]
}

// Size da el tamaño como la columna de descarga de pacman: un decimal, coma decimal ("3,0 MiB").
func Size(n uint64) string {
	v, u := unitize(float64(n), []string{"B", "KiB", "MiB", "GiB", "TiB"})
	return comma(fmt.Sprintf("%.1f %s", v, u))
}

// SizeTotal es el de las líneas "Tamaño total de la descarga": siempre MiB y dos decimales.
func SizeTotal(n uint64) string { return comma(fmt.Sprintf("%.2f MiB", float64(n)/(1<<20))) }

// Rate da la velocidad con tres cifras significativas ("7,13 MiB/s", "798 KiB/s").
func Rate(bps float64) string {
	v, u := unitize(bps, []string{"B/s", "KiB/s", "MiB/s", "GiB/s"})
	f := "%.0f"
	switch {
	case v < 10:
		f = "%.2f"
	case v < 100:
		f = "%.1f"
	}
	return comma(fmt.Sprintf(f+" %s", v, u))
}

// Clock da el tiempo transcurrido como mm:ss (o hh:mm:ss).
func Clock(d time.Duration) string {
	s := int(d.Seconds())
	if s >= 3600 {
		return fmt.Sprintf("%02d:%02d:%02d", s/3600, s%3600/60, s%60)
	}
	return fmt.Sprintf("%02d:%02d", s/60, s%60)
}

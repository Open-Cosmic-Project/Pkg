package ui

import (
	"os"
	"strconv"
	"syscall"
	"unsafe"
)

type winsize struct{ Row, Col, X, Y uint16 }

// termCols devuelve el ancho de la terminal: ioctl TIOCGWINSZ, luego $COLUMNS, luego 80.
func termCols() int {
	var ws winsize
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, os.Stdout.Fd(), syscall.TIOCGWINSZ, uintptr(unsafe.Pointer(&ws))); e == 0 && ws.Col > 0 {
		return int(ws.Col)
	}
	if c, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && c > 0 {
		return c
	}
	return 80
}

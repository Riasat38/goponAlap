//go:build windows

package console

import (
	"os"
	"syscall"
)

const enableVirtualTerminalProcessing = 0x0004

// enableColors turns on ANSI escape-code handling in the Windows console.
// Returns false if that's not possible; then we print without color.
func enableColors() bool {
	h := syscall.Handle(os.Stdout.Fd())
	var mode uint32
	if err := syscall.GetConsoleMode(h, &mode); err != nil {
		return false // not a console (e.g. output redirected to a file)
	}
	setMode := syscall.NewLazyDLL("kernel32.dll").NewProc("SetConsoleMode")
	r, _, _ := setMode.Call(uintptr(h), uintptr(mode|enableVirtualTerminalProcessing))
	return r != 0
}

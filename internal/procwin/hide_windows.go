//go:build windows

package procwin

import (
	"os/exec"
	"syscall"
)

// Hide prevents a console window flash for child processes spawned
// from the GUI process.
func Hide(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000} // CREATE_NO_WINDOW
}

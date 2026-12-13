//go:build !windows

package procwin

import "os/exec"

func Hide(cmd *exec.Cmd) {}

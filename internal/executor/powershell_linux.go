//go:build linux

package executor

import "os/exec"

// protectPowerShellStdin is only needed on Windows.
func protectPowerShellStdin(*exec.Cmd) {}

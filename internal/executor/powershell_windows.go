//go:build windows

package executor

import (
	"os/exec"
	"strings"
	"syscall"
)

// protectPowerShellStdin ends the command line of cmd with a space, so that
// PowerShell receives all of its stdin.
//
// AVG Antivirus loads ArPotEx64.dll into 64-bit PowerShell. When the raw
// command line ends in " -", that module reads stdin itself and drops what
// it read: every other chunk of the script is lost, starting with the first.
// A command of 30 bytes or more then runs partly or not at all, usually with
// exit code 0. It makes no difference whether stdin is a pipe or a file.
//
// PowerShell parses "- " like "-", and cmd.exe starts programs with the same
// trailing space for "powershell -Command - < file". The script still
// reaches script block logging and AMSI, which work inside PowerShell.
//
// cmd's arguments must not need quoting.
func protectPowerShellStdin(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: strings.Join(cmd.Args, " ") + " "}
}

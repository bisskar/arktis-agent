//go:build windows

package executor

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

// TestPowerShellRunsWholeCommand starts the real powershell.exe. On a host
// where other software reads PowerShell's stdin (see
// protectPowerShellStdin), lines of the longer scripts go missing.
func TestPowerShellRunsWholeCommand(t *testing.T) {
	for _, lines := range []int{1, 5, 1000, 10000} { // 10000 lines are 90 KB
		for _, marker := range []string{"", testMarker} {
			t.Run(fmt.Sprintf("lines=%d,marker=%q", lines, marker), func(t *testing.T) {
				var script, want strings.Builder
				for i := 0; i < lines; i++ {
					fmt.Fprintf(&script, "'L%05d'\n", i)
					fmt.Fprintf(&want, "L%05d\r\n", i)
				}
				script.WriteString("exit 7\n")

				res, err := ExecuteCommand(ExecRequest{
					Ctx:            context.Background(),
					ScriptsDir:     t.TempDir(),
					Command:        script.String(),
					ExecutorName:   "powershell",
					RunMarker:      marker,
					TimeoutSeconds: 120,
				})
				if err != nil || res.ExitCode != 7 || res.Stderr != "" {
					t.Errorf("exit=%d err=%v stderr=%q, want exit 7", res.ExitCode, err, res.Stderr)
				}
				if res.Stdout != want.String() {
					t.Errorf("only %d of %d lines ran", strings.Count(res.Stdout, "\n"), lines)
				}
			})
		}
	}
}

// Hosts without the interfering software pass the test above either way, so
// the command line is pinned here as PowerShell itself sees it.
func TestPowerShellCommandLine(t *testing.T) {
	res, err := ExecuteCommand(ExecRequest{
		Ctx:            context.Background(),
		ScriptsDir:     t.TempDir(),
		Command:        "'[' + [Environment]::CommandLine + ']'",
		ExecutorName:   "powershell",
		TimeoutSeconds: 120,
	})
	const want = "[powershell.exe -NoProfile -NonInteractive -Command - ]"
	if err != nil || strings.TrimSpace(res.Stdout) != want {
		t.Errorf("err=%v stderr=%q, command line %q, want %q", err, res.Stderr, res.Stdout, want)
	}
}

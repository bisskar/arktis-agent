package executor

import (
	"context"
	"io"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

const testMarker = "arktis-run-1a2b3c4d"

// runShell runs the variant for the current OS through ExecuteCommand.
func runShell(t *testing.T, unix, windows string, req ExecRequest) (ExecResult, error) {
	t.Helper()
	req.Ctx = context.Background()
	req.ScriptsDir = t.TempDir()
	req.ExecutorName, req.Command = "sh", unix
	if runtime.GOOS == "windows" {
		req.ExecutorName, req.Command = "command_prompt", "@echo off\n"+windows
	}
	return ExecuteCommand(req)
}

func TestStagedScriptName(t *testing.T) {
	t.Parallel()
	for marker, prefix := range map[string]string{"": "arktis-", testMarker: testMarker + "-"} {
		res, err := runShell(t, `basename "$0"`, "echo %~nx0", ExecRequest{RunMarker: marker})
		if err != nil {
			t.Fatalf("marker %q: %v", marker, err)
		}
		name := strings.TrimSpace(res.Stdout)
		if !strings.HasPrefix(name, prefix) {
			t.Errorf("marker %q: script %q lacks prefix %q", marker, name, prefix)
		}
		if marker == "" && strings.HasPrefix(name, "arktis-run-") {
			t.Errorf("script %q carries a marker that was not sent", name)
		}
	}
}

func TestPowerShellStdin(t *testing.T) {
	t.Parallel()
	const preamble = "$ProgressPreference='SilentlyContinue';" +
		"$InformationPreference='SilentlyContinue';" +
		"$WarningPreference='SilentlyContinue';" +
		"$ErrorActionPreference='Continue';\n"
	for _, tc := range []struct {
		marker  string
		silence bool
		want    string
	}{
		{"", false, "Get-Date"},
		{"", true, preamble + "Get-Date"},
		{testMarker, false, "# " + testMarker + "\nGet-Date"},
		{testMarker, true, "# " + testMarker + "\n" + preamble + "Get-Date"},
	} {
		cmd := buildPowerShellCmd(context.Background(), "Get-Date", tc.marker, tc.silence)
		got, err := io.ReadAll(cmd.Stdin)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != tc.want {
			t.Errorf("marker=%q silence=%v: stdin %q, want %q", tc.marker, tc.silence, got, tc.want)
		}
	}
}

func TestHostTimestampsAndPid(t *testing.T) {
	t.Parallel()
	before := time.Now()
	res, err := runShell(t, "echo $$; exit 7", "exit 7", ExecRequest{})
	after := time.Now()
	if err != nil || res.ExitCode != 7 {
		t.Fatalf("exit=%d err=%v, want 7", res.ExitCode, err)
	}
	if res.StartedAt.Before(before) || res.FinishedAt.Before(res.StartedAt) || res.FinishedAt.After(after) {
		t.Errorf("times out of order: %s, %s, %s, %s", before, res.StartedAt, res.FinishedAt, after)
	}
	if res.StartedAt.Location() != time.UTC || res.FinishedAt.Location() != time.UTC {
		t.Errorf("times are not UTC: %s, %s", res.StartedAt, res.FinishedAt)
	}
	if res.Pid <= 0 {
		t.Errorf("pid = %d", res.Pid)
	}
	if runtime.GOOS != "windows" && strings.TrimSpace(res.Stdout) != strconv.Itoa(res.Pid) {
		t.Errorf("pid = %d, the shell reports %q", res.Pid, res.Stdout)
	}
}

func TestNothingStartedLeavesHostFieldsEmpty(t *testing.T) {
	t.Setenv("PATH", "") // so that powershell.exe cannot be found
	requests := map[string]ExecRequest{
		"unknown executor": {ExecutorName: "zsh"},
		"missing binary":   {ExecutorName: "powershell"},
	}
	for name, req := range requests {
		req.Ctx = context.Background()
		res, err := ExecuteCommand(req)
		if err == nil || res.ExitCode == 0 {
			t.Errorf("%s: exit=%d err=%v, want a failure", name, res.ExitCode, err)
		}
		if res.Pid != 0 || !res.StartedAt.IsZero() || !res.FinishedAt.IsZero() {
			t.Errorf("%s: host fields set: %+v", name, res)
		}
	}
}

// The children below outlive the 1 s limit by far and inherit the output
// pipes, so these tests also prove that the wait after the limit is bounded.
const heldOutputBound = 8 * time.Second

func TestTimeoutReturns124(t *testing.T) {
	t.Parallel()
	start := time.Now()
	res, err := runShell(t, "echo partial; sleep 15; true", "echo partial\nping -n 16 127.0.0.1", ExecRequest{TimeoutSeconds: 1})
	if elapsed := time.Since(start); elapsed > heldOutputBound {
		t.Errorf("took %s with a 1 s limit", elapsed)
	}
	if err == nil || res.ExitCode != 124 {
		t.Errorf("exit=%d err=%v, want 124 and an error", res.ExitCode, err)
	}
	if !strings.Contains(res.Stderr, "[TIMEOUT] Command exceeded 1s limit") {
		t.Errorf("stderr lacks the [TIMEOUT] line: %q", res.Stderr)
	}
	if !strings.Contains(res.Stdout, "partial") {
		t.Errorf("output before the limit was lost: %q", res.Stdout)
	}
	if res.Pid <= 0 || !res.FinishedAt.After(res.StartedAt) {
		t.Errorf("host fields missing: %+v", res)
	}
}

func TestOwnExitCodeIsNotATimeout(t *testing.T) {
	t.Parallel()
	start := time.Now()
	res, _ := runShell(t, "sleep 15 & exit 3", "start /b ping -n 16 127.0.0.1\nexit 3", ExecRequest{TimeoutSeconds: 1})
	if elapsed := time.Since(start); elapsed > heldOutputBound {
		t.Errorf("took %s with a 1 s limit", elapsed)
	}
	if res.ExitCode != 3 || strings.Contains(res.Stderr, "[TIMEOUT]") {
		t.Errorf("exit=%d stderr=%q, want 3 without a timeout", res.ExitCode, res.Stderr)
	}
}

func TestBackgroundOutputWithinLimitIsKept(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	t.Parallel()
	// The child writes later than outputGrace after the shell has exited.
	res, err := runShell(t, "(sleep 3; echo late) & exit 0", "", ExecRequest{TimeoutSeconds: 30})
	if err != nil || res.ExitCode != 0 || !strings.Contains(res.Stdout, "late") {
		t.Errorf("exit=%d err=%v stdout=%q, want the late output", res.ExitCode, err, res.Stdout)
	}
}

func TestKilledByOthersIsNotATimeout(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs POSIX signals")
	}
	t.Parallel()
	res, _ := runShell(t, "kill -9 $$", "", ExecRequest{TimeoutSeconds: 30})
	if res.ExitCode != -1 || strings.Contains(res.Stderr, "[TIMEOUT]") {
		t.Errorf("exit=%d stderr=%q, want -1 without a timeout", res.ExitCode, res.Stderr)
	}
}

func TestTimeoutLineSurvivesFullStderr(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	t.Parallel()
	res, _ := runShell(t, "head -c 1100000 /dev/zero >&2; exec sleep 15", "", ExecRequest{TimeoutSeconds: 1})
	if !res.StderrTruncated || !strings.HasSuffix(res.Stderr, "[TIMEOUT] Command exceeded 1s limit") {
		t.Errorf("truncated=%v, stderr ends %q", res.StderrTruncated, res.Stderr[max(0, len(res.Stderr)-60):])
	}
}

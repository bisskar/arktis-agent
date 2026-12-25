package executor

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
	"unicode/utf8"
)

const maxOutputBytes = 1 * 1024 * 1024 // 1 MB

// ExecRequest bundles the inputs to ExecuteCommand. Using a struct keeps
// the call site readable as the parameter list grows (e.g. opt-in
// PowerShell preference suppression).
type ExecRequest struct {
	Ctx                context.Context
	ScriptsDir         string
	Command            string
	ExecutorName       string
	ElevationRequired  bool
	TimeoutSeconds     int
	SilencePreferences bool
	RunMarker          string // optional; the caller must have validated it
}

// ExecResult is the outcome of running a backend-issued command.
type ExecResult struct {
	Stdout          string
	Stderr          string
	StdoutTruncated bool
	StderrTruncated bool
	ExitCode        int
	DurationSeconds float64

	// Host clock, UTC. Both times are zero and Pid is 0 when no process
	// was started.
	StartedAt  time.Time
	FinishedAt time.Time
	Pid        int
}

// ExecuteCommand runs a command through the specified shell WITHOUT encoding.
//
// Commands are executed in plain text so that detection rules (EDR, Sysmon,
// Sentinel) can see the actual command line in process creation events.
// This is critical for atomic test validation — base64-encoded commands
// are invisible to most detection rules.
//
// Shell dispatch:
//   - powershell      → powershell.exe -NoProfile -NonInteractive -Command -
//   - command_prompt  → writes temp .bat file, runs cmd.exe /C <file>
//   - bash            → /bin/bash <tmp.sh>
//   - sh              → /bin/sh   <tmp.sh>
//
// req.ScriptsDir is the agent-private directory used for staging temp
// scripts; it must exist with mode 0700 (caller's responsibility). An
// unknown ExecutorName is rejected — we never silently downgrade to
// /bin/sh -c.
func ExecuteCommand(req ExecRequest) (ExecResult, error) {
	timeoutSec := req.TimeoutSeconds
	if timeoutSec <= 0 {
		timeoutSec = 300
	}

	cmdCtx, cancel := context.WithTimeout(req.Ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()

	var (
		cmd     *exec.Cmd
		tmpFile string // staged script path; cleaned up below if non-empty
		err     error
	)

	switch strings.ToLower(req.ExecutorName) {
	case "powershell":
		cmd = buildPowerShellCmd(cmdCtx, req.Command, req.RunMarker, req.SilencePreferences)

	case "command_prompt":
		cmd, tmpFile, err = buildCmdPromptCmd(cmdCtx, req.ScriptsDir, req.Command, req.RunMarker)
		if err != nil {
			return ExecResult{ExitCode: 1}, fmt.Errorf("stage cmd script: %w", err)
		}

	case "bash":
		cmd, tmpFile, err = buildShellCmd(cmdCtx, req.ScriptsDir, req.Command, req.RunMarker, "/bin/bash", req.ElevationRequired)
		if err != nil {
			return ExecResult{ExitCode: 1}, fmt.Errorf("stage bash script: %w", err)
		}

	case "sh":
		cmd, tmpFile, err = buildShellCmd(cmdCtx, req.ScriptsDir, req.Command, req.RunMarker, "/bin/sh", req.ElevationRequired)
		if err != nil {
			return ExecResult{ExitCode: 1}, fmt.Errorf("stage sh script: %w", err)
		}

	default:
		// Reject unknown executors instead of silently downgrading to the
		// most permissive shell on the host.
		return ExecResult{
			Stderr:   fmt.Sprintf("unknown executor_name %q (allowed: powershell, command_prompt, bash, sh)", req.ExecutorName),
			ExitCode: 2,
		}, fmt.Errorf("unknown executor_name %q", req.ExecutorName)
	}

	if tmpFile != "" {
		defer os.Remove(tmpFile)
	}

	// Strip the agent's environment from the child. We only forward a
	// minimal set of OS env vars — anything secret-shaped that the agent
	// inherited (ARKTIS_KEY, cloud creds, systemd EnvironmentFile entries)
	// is deliberately excluded so a backend-issued `env` can't exfiltrate it.
	cmd.Env = minimalEnv()

	run := runProcess(cmdCtx, cmd)

	stdout, stdoutTruncated := truncate(run.stdout, maxOutputBytes)
	stderr, stderrTruncated := truncate(run.stderr, maxOutputBytes)

	res := ExecResult{
		Stdout:          stdout,
		Stderr:          stderr,
		StdoutTruncated: stdoutTruncated,
		StderrTruncated: stderrTruncated,
		ExitCode:        run.exitCode,
		DurationSeconds: run.duration.Seconds(),
		StartedAt:       run.startedAt,
		FinishedAt:      run.finishedAt,
		Pid:             run.pid,
	}

	if run.timedOut {
		// Appended after truncation, so a full stderr cannot cut it off.
		res.Stderr += fmt.Sprintf("\n[TIMEOUT] Command exceeded %ds limit", timeoutSec)
		return res, fmt.Errorf("command timed out after %ds", timeoutSec)
	}
	return res, run.err
}

// buildPowerShellCmd creates a PowerShell process that executes the command
// via stdin piping. The process command line shows:
//
//	powershell.exe -NoProfile -NonInteractive -Command -
//
// and the actual command goes through stdin, but PowerShell still logs
// the script block content in ScriptBlock Logging (Event ID 4104) which
// detection rules can read.
//
// We deliberately do NOT pass -ExecutionPolicy Bypass: it's a
// high-fidelity malicious-PowerShell indicator that EDR rules look for,
// and the agent has no business pretending to be malware on the host.
// If the host policy is Restricted/AllSigned the test should fail loudly
// rather than be smuggled past it.
//
// silencePreferences is opt-in per-test: when false (the default), the
// preamble is omitted so $ErrorActionPreference stays at Stop and real
// failures surface as non-zero exit. When true, the original
// SilentlyContinue / Continue preamble is restored for atomics that
// depend on the legacy behaviour.
//
// A non-empty runMarker becomes the first stdin line, "# <marker>", ahead
// of the preamble, so script block logging records it.
func buildPowerShellCmd(ctx context.Context, command, runMarker string, silencePreferences bool) *exec.Cmd {
	cmd := exec.CommandContext(ctx,
		"powershell.exe",
		"-NoProfile",
		"-NonInteractive",
		"-Command", "-",
	)
	protectPowerShellStdin(cmd)

	fullScript := command
	if silencePreferences {
		preamble := "$ProgressPreference='SilentlyContinue';" +
			"$InformationPreference='SilentlyContinue';" +
			"$WarningPreference='SilentlyContinue';" +
			"$ErrorActionPreference='Continue';\n"
		fullScript = preamble + command
	}
	if runMarker != "" {
		fullScript = "# " + runMarker + "\n" + fullScript
	}
	cmd.Stdin = strings.NewReader(fullScript)
	return cmd
}

// scriptPattern returns the os.CreateTemp pattern for a staged script. The
// file name shows up in process telemetry, so it carries the run marker
// when there is one.
func scriptPattern(runMarker, ext string) string {
	if runMarker == "" {
		runMarker = "arktis"
	}
	return runMarker + "-*" + ext
}

// buildCmdPromptCmd writes the command to a temp .bat file under scriptsDir
// (created with mode 0600 + an unguessable suffix via os.CreateTemp) and
// executes it with cmd.exe /c. The caller is responsible for removing the
// returned path.
func buildCmdPromptCmd(ctx context.Context, scriptsDir, command, runMarker string) (*exec.Cmd, string, error) {
	f, err := os.CreateTemp(scriptsDir, scriptPattern(runMarker, ".bat"))
	if err != nil {
		return nil, "", fmt.Errorf("create temp script: %w", err)
	}
	tmpFile := f.Name()

	// Ensure CRLF line endings for Windows batch files.
	script := strings.ReplaceAll(command, "\n", "\r\n")
	if _, err := f.WriteString(script); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpFile)
		return nil, "", fmt.Errorf("write temp script: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpFile)
		return nil, "", fmt.Errorf("close temp script: %w", err)
	}

	return exec.CommandContext(ctx, "cmd.exe", "/C", tmpFile), tmpFile, nil
}

// buildShellCmd writes the command to a temp .sh script under scriptsDir
// (created with mode 0600 + an unguessable suffix via os.CreateTemp) and
// returns a Cmd that invokes `<shell> <tmpFile>`. The caller is responsible
// for removing the returned path.
//
// Why not bash -c? Complex commands contain quotes, $variables, backticks,
// pipes, and multi-line heredocs that break shell argument parsing. A temp
// file avoids all escaping issues. Detection visibility is preserved
// because each command inside the script spawns a child process with its
// full command line visible to auditd/sysmon.
func buildShellCmd(ctx context.Context, scriptsDir, command, runMarker, shell string, elevationRequired bool) (*exec.Cmd, string, error) {
	f, err := os.CreateTemp(scriptsDir, scriptPattern(runMarker, ".sh"))
	if err != nil {
		return nil, "", fmt.Errorf("create temp script: %w", err)
	}
	tmpFile := f.Name()

	script := fmt.Sprintf("#!%s\n%s\n", shell, command)
	if _, err := f.WriteString(script); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpFile)
		return nil, "", fmt.Errorf("write temp script: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpFile)
		return nil, "", fmt.Errorf("close temp script: %w", err)
	}

	if elevationRequired {
		return exec.CommandContext(ctx, "sudo", shell, tmpFile), tmpFile, nil
	}
	return exec.CommandContext(ctx, shell, tmpFile), tmpFile, nil
}

func truncate(s string, maxBytes int) (string, bool) {
	if len(s) <= maxBytes {
		return s, false
	}
	// Back up to a UTF-8 rune boundary so we don't emit invalid UTF-8
	// (which JSON encoding would later replace with U+FFFD).
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "\n[OUTPUT TRUNCATED at 1MB]", true
}

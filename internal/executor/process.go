package executor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"time"
)

const (
	exitTimeout   = 124
	exitExecError = 1

	// outputGrace is how long the agent keeps reading output after the time
	// limit (or shutdown) when a child of the command still holds it open.
	outputGrace = 2 * time.Second
)

// processResult is the raw outcome of runProcess. The times and pid are
// zero when the process could not be started.
type processResult struct {
	stdout, stderr        string
	exitCode              int
	timedOut              bool // the agent killed the process at its deadline
	duration              time.Duration
	startedAt, finishedAt time.Time
	pid                   int
	err                   error // for the agent's own log
}

// runProcess starts cmd, which must have been created with ctx, and waits
// for it and its output. ctx's deadline is the command's time limit.
//
// The output pipes are owned here rather than by os/exec: Cmd.WaitDelay
// counts from the exit of the process, so it would either cut off output
// that a background child writes within the time limit, or wait far past it.
func runProcess(ctx context.Context, cmd *exec.Cmd) processResult {
	stdout, err := newCapture()
	if err != nil {
		return processResult{exitCode: exitExecError, err: fmt.Errorf("exec error: %w", err)}
	}
	defer stdout.close()
	stderr, err := newCapture()
	if err != nil {
		return processResult{exitCode: exitExecError, err: fmt.Errorf("exec error: %w", err)}
	}
	defer stderr.close()
	cmd.Stdout, cmd.Stderr = stdout.w, stderr.w

	// Both are written before Wait returns, if at all.
	var cancelled bool
	var killErr error
	cmd.Cancel = func() error {
		cancelled = true
		killErr = cmd.Process.Kill()
		return killErr
	}
	// Only stdin is still copied by os/exec; do not wait for a child that
	// inherited it.
	cmd.WaitDelay = outputGrace

	start := time.Now()
	if err := cmd.Start(); err != nil {
		return processResult{
			exitCode: exitExecError,
			duration: time.Since(start),
			err:      fmt.Errorf("exec error: %w", err),
		}
	}
	stdout.start()
	stderr.start()

	waitErr := cmd.Wait()
	awaitOutput(ctx, stdout, stderr)

	res := processResult{
		stdout:    stdout.buf.String(),
		stderr:    stderr.buf.String(),
		duration:  time.Since(start),
		startedAt: start.UTC(),
		pid:       cmd.Process.Pid,
	}
	// Derived from the monotonic duration, so a clock step during the run
	// cannot put the finish before the start.
	res.finishedAt = res.startedAt.Add(res.duration)

	if cancelled && killErr != nil && !errors.Is(killErr, os.ErrProcessDone) {
		res.err = fmt.Errorf("could not stop the command: %w", killErr)
	}

	var exitErr *exec.ExitError
	switch {
	case cancelled && killErr == nil && errors.Is(ctx.Err(), context.DeadlineExceeded) && !exitedByItself(cmd.ProcessState):
		res.timedOut = true
		res.exitCode = exitTimeout
	case waitErr == nil, errors.As(waitErr, &exitErr), errors.Is(waitErr, exec.ErrWaitDelay),
		cancelled && cmd.ProcessState != nil:
		res.exitCode = cmd.ProcessState.ExitCode()
	default:
		res.exitCode = exitExecError
		res.err = fmt.Errorf("exec error: %w", waitErr)
	}
	return res
}

// exitedByItself reports whether a process that the agent also tried to
// kill had already ended with its own exit code. On Unix a signal can still
// be delivered to a finished process that was not yet reaped. On Windows
// killing a finished process fails, so a successful kill settles it.
func exitedByItself(state *os.ProcessState) bool {
	return runtime.GOOS != "windows" && state != nil && state.Exited()
}

// capture collects one output stream of a child process through a pipe.
type capture struct {
	r, w *os.File
	buf  bytes.Buffer // read only after done is closed
	done chan struct{}
}

func newCapture() (*capture, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	return &capture{r: r, w: w, done: make(chan struct{})}, nil
}

// start drops the parent's write end and begins reading.
func (c *capture) start() {
	_ = c.w.Close()
	go func() {
		defer close(c.done)
		_, _ = io.Copy(&c.buf, c.r)
	}()
}

func (c *capture) close() {
	_ = c.w.Close()
	_ = c.r.Close()
}

// awaitOutput returns once every stream is fully read, or outputGrace after
// ctx is done, whichever is first. The buffers are safe to read afterwards.
func awaitOutput(ctx context.Context, streams ...*capture) {
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		for _, c := range streams {
			<-c.done
		}
	}()

	select {
	case <-drained:
		return
	case <-ctx.Done():
	}

	grace := time.NewTimer(outputGrace)
	defer grace.Stop()
	select {
	case <-drained:
	case <-grace.C:
		for _, c := range streams {
			_ = c.r.Close() // unblocks the reader
		}
		<-drained
	}
}

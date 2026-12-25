package session

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/bisskar/arktis-agent/internal/audit"
	"github.com/bisskar/arktis-agent/internal/protocol"
)

type recordingSender struct{ results []protocol.ExecResultMessage }

func (s *recordingSender) Send(msg interface{}) error {
	s.results = append(s.results, msg.(protocol.ExecResultMessage))
	return nil
}

// runExec sends msg through a fresh Manager and returns the only result
// and the audit log.
func runExec(t *testing.T, msg protocol.ExecMessage) (protocol.ExecResultMessage, string) {
	t.Helper()
	auditPath := filepath.Join(t.TempDir(), "audit.log")
	auditLog, err := audit.Open(audit.Options{Path: auditPath})
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	defer auditLog.Close()

	msg.RequestID = "req-1"
	sender := &recordingSender{}
	m := NewManager(Config{ScriptsDir: t.TempDir(), Audit: auditLog})
	m.HandleExec(context.Background(), &msg, sender)
	if len(sender.results) != 1 {
		t.Fatalf("got %d results, want 1", len(sender.results))
	}
	log, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	return sender.results[0], string(log)
}

func shellExec(command string) protocol.ExecMessage {
	name := "sh"
	if runtime.GOOS == "windows" {
		name = "command_prompt"
	}
	return protocol.ExecMessage{Command: command, ExecutorName: name}
}

func TestHandleExecRefusesInvalidRunMarker(t *testing.T) {
	t.Parallel()
	for _, marker := range []string{
		"../x", "A B", "abc", "-abcd", "arktis-run-1\n", "arktis_run", strings.Repeat("a", 41),
	} {
		canary := filepath.Join(t.TempDir(), "ran")
		msg := shellExec("echo x > " + canary)
		msg.RunMarker = marker
		res, _ := runExec(t, msg)

		if res.ExitCode != 400 || res.Stderr != "invalid run_marker" {
			t.Errorf("marker %q: exit=%d stderr=%q, want 400 and the refusal", marker, res.ExitCode, res.Stderr)
		}
		if _, err := os.Stat(canary); !os.IsNotExist(err) {
			t.Errorf("marker %q: the command ran", marker)
		}
		frame, err := json.Marshal(res)
		if err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"started_at", "finished_at", "pid"} {
			if strings.Contains(string(frame), `"`+key+`"`) {
				t.Errorf("marker %q: refusal carries %s: %s", marker, key, frame)
			}
		}
	}
}

func TestHandleExecFillsV2Fields(t *testing.T) {
	t.Parallel()
	for _, marker := range []string{"", "arktis-run-1a2b3c4d", "abcd", strings.Repeat("a", 40)} {
		msg := shellExec("echo hi")
		msg.RunMarker = marker
		res, auditLog := runExec(t, msg)

		if res.ExitCode != 0 || !strings.Contains(res.Stdout, "hi") {
			t.Fatalf("marker %q: exit=%d stdout=%q stderr=%q", marker, res.ExitCode, res.Stdout, res.Stderr)
		}
		if res.Pid <= 0 {
			t.Errorf("marker %q: pid = %d", marker, res.Pid)
		}
		started, err := time.Parse(time.RFC3339Nano, res.StartedAt)
		if err != nil || !strings.HasSuffix(res.StartedAt, "Z") {
			t.Errorf("marker %q: started_at %q: %v", marker, res.StartedAt, err)
		}
		finished, err := time.Parse(time.RFC3339Nano, res.FinishedAt)
		if err != nil || !strings.HasSuffix(res.FinishedAt, "Z") {
			t.Errorf("marker %q: finished_at %q: %v", marker, res.FinishedAt, err)
		}
		if finished.Before(started) {
			t.Errorf("marker %q: finished %s before started %s", marker, res.FinishedAt, res.StartedAt)
		}

		if want := `"run_marker":"` + marker + `"`; marker != "" && !strings.Contains(auditLog, want) {
			t.Errorf("audit log misses %s: %s", want, auditLog)
		}
		if marker == "" && strings.Contains(auditLog, "run_marker") {
			t.Errorf("audit log has a run_marker without a marker: %s", auditLog)
		}
	}
}

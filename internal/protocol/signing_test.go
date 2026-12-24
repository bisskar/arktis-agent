package protocol

import "testing"

func TestSigInputExecRunMarker(t *testing.T) {
	t.Parallel()
	msg := ExecMessage{
		RequestID:         "req-1",
		Command:           "echo hi",
		ExecutorName:      "bash",
		ElevationRequired: true,
		SignedAt:          "2026-01-02T03:04:05Z",
	}
	const v1 = "arktis-agent-msg-v1\nexec\n2026-01-02T03:04:05Z\nreq-1\nbash\ntrue\necho hi"

	if got := string(SigInputExec(&msg)); got != v1 {
		t.Errorf("input without a marker changed:\n got %q\nwant %q", got, v1)
	}
	msg.RunMarker = "arktis-run-1a2b3c4d"
	if got, want := string(SigInputExec(&msg)), v1+"\nrun_marker\narktis-run-1a2b3c4d"; got != want {
		t.Errorf("input with a marker:\n got %q\nwant %q", got, want)
	}
}

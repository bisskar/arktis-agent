package protocol

import (
	"fmt"
	"strconv"
)

// SigVersion is the version tag prepended to every signing input so a
// future format change can be distinguished from the current one
// without ambiguity.
const SigVersion = "arktis-agent-msg-v1"

// RunMarkerSeparator joins the run marker to the command in the signing
// input of an ExecMessage.
const RunMarkerSeparator = "\nrun_marker\n"

// SigInputExec returns the canonical bytes a backend signs (and the
// agent verifies) for an ExecMessage. The fields are joined with newlines
// in a fixed order; any drift between sender and verifier surfaces as a
// signature mismatch.
//
// A run marker is appended only when present, so the input of a message
// without one is byte-identical to protocol v1. A command that itself
// contains RunMarkerSeparator therefore signs like a shorter command with a
// marker: a signer must not sign one, and the agent refuses it.
func SigInputExec(m *ExecMessage) []byte {
	input := fmt.Sprintf(
		"%s\nexec\n%s\n%s\n%s\n%s\n%s",
		SigVersion,
		m.SignedAt,
		m.RequestID,
		m.ExecutorName,
		strconv.FormatBool(m.ElevationRequired),
		m.Command,
	)
	if m.RunMarker != "" {
		input += RunMarkerSeparator + m.RunMarker
	}
	return []byte(input)
}

// SigInputPtyOpen returns the canonical bytes a backend signs (and the
// agent verifies) for a PtyOpenMessage.
func SigInputPtyOpen(m *PtyOpenMessage) []byte {
	return []byte(fmt.Sprintf(
		"%s\npty_open\n%s\n%s\n%s\n%d\n%d",
		SigVersion,
		m.SignedAt,
		m.SessionID,
		m.TermType,
		m.Cols,
		m.Rows,
	))
}

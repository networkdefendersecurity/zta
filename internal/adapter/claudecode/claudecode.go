// Package claudecode adapts Claude Code's PreToolUse hook protocol to the
// engine. Claude Code invokes a hook with a JSON payload on stdin and treats a
// non-zero (specifically 2) exit as a block, with stderr shown as the reason.
package claudecode

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/networkdefendersecurity/zta/internal/adapter"
	"github.com/networkdefendersecurity/zta/internal/policy"
)

func init() { adapter.Register(Adapter{}) }

// Adapter implements adapter.Adapter for Claude Code.
type Adapter struct{}

func (Adapter) Name() string { return "claude-code" }

// payload is the subset of the PreToolUse hook JSON we consume.
type payload struct {
	ToolName       string         `json:"tool_name"`
	ToolInput      map[string]any `json:"tool_input"`
	SessionID      string         `json:"session_id"`
	Cwd            string         `json:"cwd"`
	PermissionMode string         `json:"permission_mode"`
}

func (Adapter) Parse(r io.Reader) (*policy.Event, error) {
	var in payload
	if err := json.NewDecoder(r).Decode(&in); err != nil {
		return nil, fmt.Errorf("decode hook payload: %w", err)
	}
	ev, err := adapter.ClaudeStyleEvent("claude-code", in.ToolName, in.ToolInput)
	if ev != nil {
		ev.Session = in.SessionID
		ev.Cwd = in.Cwd
		ev.PermissionMode = in.PermissionMode
	}
	return ev, err
}

// Respond emits the verdict.
//
// Exit 2 is the only code Claude Code reads as a block. Every other non-zero
// exit is treated like 0 and the tool proceeds, so an Ask must exit 0 exactly
// and every error path in the guard must exit 2, never 1.
func (Adapter) Respond(stdout, stderr io.Writer, d policy.Decision) int {
	switch d.Outcome {
	case policy.OutcomeAllow:
		// Silence with exit 0 defers to the normal permission flow.
		return 0
	case policy.OutcomeAsk:
		emit(stdout, "ask", fmt.Sprintf("zta: [%s/%s] %s", d.Control, d.Rule, d.Reason))
		return 0
	default:
		// The JSON is the precise signal; exit 2 with the reason on stderr is
		// the backstop, and stderr is what gets fed back to the model.
		emit(stdout, "deny", fmt.Sprintf("zta: blocked by policy [%s/%s]: %s", d.Control, d.Rule, d.Reason))
		fmt.Fprintf(stderr, "zta: blocked by policy [%s/%s]: %s\n", d.Control, d.Rule, d.Reason)
		return 2
	}
}

// emit writes the PreToolUse hook's structured verdict.
func emit(stdout io.Writer, decision, reason string) {
	out, err := json.Marshal(map[string]any{
		"hookSpecificOutput": map[string]string{
			"hookEventName":            "PreToolUse",
			"permissionDecision":       decision,
			"permissionDecisionReason": reason,
		},
	})
	if err != nil {
		return
	}
	fmt.Fprintln(stdout, string(out))
}

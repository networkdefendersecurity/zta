// Package codex adapts OpenAI Codex CLI's PreToolUse hook to the engine. Codex
// uses a Claude-Code-compatible hook schema: a JSON payload on stdin and a
// non-zero (2) exit with the reason on stderr to deny. Its file-edit tool is
// apply_patch rather than Write/Edit.
//
// Coverage note: Codex's PreToolUse currently fires for Bash, apply_patch, and
// MCP calls, and not for every shell path — pair it with Codex's built-in OS
// sandbox (sandbox_mode / approval_policy) for defense in depth.
package codex

import (
	"fmt"
	"io"

	"github.com/networkdefendersecurity/zta/internal/adapter"
	"github.com/networkdefendersecurity/zta/internal/policy"
)

func init() { adapter.Register(Adapter{}) }

// Adapter implements adapter.Adapter for Codex CLI.
type Adapter struct{}

func (Adapter) Name() string { return "codex" }

type payload struct {
	ToolName       string         `json:"tool_name"`
	ToolInput      map[string]any `json:"tool_input"`
	SessionID      string         `json:"session_id"`
	Cwd            string         `json:"cwd"`
	PermissionMode string         `json:"permission_mode"`
}

func (Adapter) Parse(r io.Reader) (*adapter.Request, error) {
	var in payload
	if err := adapter.DecodeJSON(r, &in); err != nil {
		return nil, fmt.Errorf("decode codex hook payload: %w", err)
	}
	if in.ToolName == "apply_patch" {
		// apply_patch's input shape is not stable across versions; gate on the
		// patch text as write content (so secret-in-code rules still apply)
		// rather than guessing a file_path key.
		if patch, err := firstString(in.ToolInput, "input", "patch", "content"); err == nil {
			return request(in.ToolName, &policy.Event{
				Agent:          "codex",
				Action:         policy.ActionFileWrite,
				Content:        patch,
				Session:        in.SessionID,
				Cwd:            in.Cwd,
				PermissionMode: in.PermissionMode,
			}), nil
		} else {
			return nil, fmt.Errorf("invalid apply_patch payload: %w", err)
		}
	}
	ev, err := adapter.ClaudeStyleEvent("codex", in.ToolName, in.ToolInput)
	if ev != nil {
		ev.Session = in.SessionID
		ev.Cwd = in.Cwd
		ev.PermissionMode = in.PermissionMode
	}
	if err != nil {
		return nil, err
	}
	return request(in.ToolName, ev), nil
}

func request(toolName string, ev *policy.Event) *adapter.Request {
	return &adapter.Request{
		Event: ev, ToolName: toolName,
		Containment:  adapter.ContainmentObservation{Support: adapter.ContainmentUnknown, State: adapter.ContainmentStateUnknown},
		Capabilities: adapter.Capabilities{GatedActions: []policy.Action{policy.ActionExec, policy.ActionFileWrite, policy.ActionMCP}},
	}
}

// Respond emits the verdict. Codex's hook protocol has no third state: it
// reads an exit code and stderr, and nothing else. An Ask therefore denies
// here rather than degrading to an allow, so making a command unreadable can
// never be a way to get it run.
func (Adapter) Respond(stdout, stderr io.Writer, d policy.Decision) (int, error) {
	if d.Permitted() {
		return 0, nil
	}
	label := "blocked by policy"
	if d.Outcome == policy.OutcomeAsk {
		label = "blocked (needs review; this agent cannot prompt)"
	}
	_, err := fmt.Fprintf(stderr, "zta: %s [%s/%s]: %s\n", label, d.Control, d.Rule, d.Reason)
	return 2, err
}

// firstString returns the first present, non-empty string among keys.
func firstString(m map[string]any, keys ...string) (string, error) {
	for _, k := range keys {
		if _, exists := m[k]; !exists {
			continue
		}
		return adapter.StringField(m, k, false)
	}
	return "", fmt.Errorf("missing patch text in %v", keys)
}

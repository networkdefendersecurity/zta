// Package cursor adapts Cursor's hooks (introduced in Cursor 1.7) to the engine.
// Cursor invokes a hook per event with a JSON payload on stdin and reads the
// verdict from a JSON object on stdout: {"permission":"allow|deny|ask"}. An exit
// code of 2 also blocks, which we use to stay fail-closed on a deny.
//
// The relevant blocking events carry different shapes:
//   - beforeShellExecution: top-level "command"
//   - preToolUse:           "tool_name" + "tool_input" (Claude-style)
//   - beforeReadFile:       "file_path"
package cursor

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/networkdefendersecurity/zta/internal/adapter"
	"github.com/networkdefendersecurity/zta/internal/policy"
)

func init() { adapter.Register(Adapter{}) }

// Adapter implements adapter.Adapter for Cursor.
type Adapter struct{}

func (Adapter) Name() string { return "cursor" }

type payload struct {
	HookEvent string         `json:"hook_event_name"`
	Command   *string        `json:"command"`   // beforeShellExecution
	ToolName  *string        `json:"tool_name"` // preToolUse
	ToolInput map[string]any `json:"tool_input"`
	FilePath  *string        `json:"file_path"` // beforeReadFile
	SessionID string         `json:"session_id"`
	Cwd       string         `json:"cwd"`
}

func (Adapter) Parse(r io.Reader) (*adapter.Request, error) {
	var in payload
	if err := adapter.DecodeJSON(r, &in); err != nil {
		return nil, fmt.Errorf("decode cursor hook payload: %w", err)
	}
	var ev *policy.Event
	var err error
	selectors := 0
	for _, present := range []bool{in.Command != nil, in.ToolName != nil, in.FilePath != nil} {
		if present {
			selectors++
		}
	}
	if selectors > 1 {
		return nil, fmt.Errorf("cursor payload has conflicting operation fields")
	}
	switch {
	case in.Command != nil:
		if *in.Command == "" {
			return nil, fmt.Errorf("cursor command must not be empty")
		}
		// Shell is deliberately left unknown. beforeShellExecution carries the
		// text of whatever shell the platform provides, which is PowerShell on
		// Windows, and nothing in the payload says which. Claiming "posix" here
		// would let a POSIX parse produce a confident answer about PowerShell.
		ev = &policy.Event{Agent: "cursor", Action: policy.ActionExec, Command: *in.Command}
	case in.ToolName != nil:
		ev, err = adapter.ClaudeStyleEvent("cursor", *in.ToolName, in.ToolInput)
	case in.FilePath != nil:
		if *in.FilePath == "" {
			return nil, fmt.Errorf("cursor file path must not be empty")
		}
		ev = &policy.Event{Agent: "cursor", Action: policy.ActionFileRead, Path: *in.FilePath}
	default:
		return nil, fmt.Errorf("cursor payload has no operation field for %q", in.HookEvent)
	}
	if ev != nil {
		ev.Session = in.SessionID
		ev.Cwd = in.Cwd
	}
	if err != nil {
		return nil, err
	}
	toolName := in.HookEvent
	if in.ToolName != nil {
		toolName = *in.ToolName
	}
	return &adapter.Request{
		Event: ev, ToolName: toolName,
		Containment:  adapter.ContainmentObservation{Support: adapter.ContainmentUnknown, State: adapter.ContainmentStateUnknown},
		Capabilities: adapter.Capabilities{InteractiveAsk: true, GatedActions: []policy.Action{policy.ActionExec, policy.ActionFileRead, policy.ActionFileWrite, policy.ActionNetwork, policy.ActionMCP}},
	}, nil
}

func (Adapter) Respond(stdout, stderr io.Writer, d policy.Decision) (int, error) {
	if d.Permitted() {
		_, err := fmt.Fprintln(stdout, `{"permission":"allow"}`)
		return 0, err
	}
	verdict, msg := "deny", fmt.Sprintf("zta: blocked by policy [%s/%s]: %s", d.Control, d.Rule, d.Reason)
	if d.Outcome == policy.OutcomeAsk {
		verdict, msg = "ask", fmt.Sprintf("zta: [%s/%s] %s", d.Control, d.Rule, d.Reason)
	}
	out, err := json.Marshal(map[string]string{"permission": verdict, "agent_message": msg, "user_message": msg})
	if err != nil {
		return 2, err
	}
	_, err = fmt.Fprintln(stdout, string(out))
	if verdict == "ask" {
		// A prompt cannot also be a block, so the exit-2 backstop is given up
		// here. The JSON is the only signal.
		return 0, err
	}
	return 2, err // also blocks, keeping us fail-closed if the JSON is ignored
}

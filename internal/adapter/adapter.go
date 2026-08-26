// Package adapter translates between a specific coding agent's native
// interception format and the normalized policy.Event/Decision the engine uses.
// Each supported agent registers one Adapter. Agents without an enforceable
// native hook have no zta enforcement integration in this milestone.
package adapter

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/networkdefendersecurity/zta/internal/policy"
)

// ErrPassthrough signals that an event is outside the policy's scope (e.g. a
// tool this guard doesn't gate) and should be allowed without evaluation.
var ErrPassthrough = errors.New("event not subject to policy")

const maxHookPayloadBytes = 16 << 20

// DecodeJSON reads exactly one non-null JSON value. Hook invocations carry one
// operation, so trailing data is ambiguous and must not be ignored.
func DecodeJSON(r io.Reader, dst any) error {
	limited := &io.LimitedReader{R: r, N: maxHookPayloadBytes + 1}
	dec := json.NewDecoder(limited)
	if err := dec.Decode(dst); err != nil {
		if limited.N == 0 {
			return fmt.Errorf("hook payload exceeds %d bytes", maxHookPayloadBytes)
		}
		return err
	}
	var extra json.RawMessage
	err := dec.Decode(&extra)
	if limited.N == 0 {
		return fmt.Errorf("hook payload exceeds %d bytes", maxHookPayloadBytes)
	}
	if err != io.EOF {
		if err == nil {
			return errors.New("hook payload contains more than one JSON value")
		}
		return fmt.Errorf("trailing hook payload data: %w", err)
	}
	return nil
}

// StringField returns a required string field. Empty strings are accepted only
// for fields such as write content where an empty value is a valid operation.
func StringField(m map[string]any, key string, allowEmpty bool) (string, error) {
	v, exists := m[key]
	if !exists {
		return "", fmt.Errorf("missing required field %q", key)
	}
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("field %q must be a string", key)
	}
	if !allowEmpty && s == "" {
		return "", fmt.Errorf("field %q must not be empty", key)
	}
	return s, nil
}

// Adapter wires one agent's interception protocol to the engine.
type Adapter interface {
	// Name is the stable identifier used on the command line (e.g. "claude-code").
	Name() string
	// Parse reads one interception payload and normalizes it. It returns
	// ErrPassthrough for events the guard does not gate.
	Parse(r io.Reader) (*Request, error)
	// Respond emits the decision in the agent's expected format and returns the
	// process exit code the agent interprets (0 allow, non-zero block). Some
	// agents read the verdict from a JSON object on stdout, others from a
	// message on stderr plus the exit code, so both streams are provided.
	Respond(stdout, stderr io.Writer, d policy.Decision) (int, error)
}

// ContainmentSupport describes whether the harness documents native process
// containment for this adapter family. It does not report runtime state.
type ContainmentSupport string

const (
	ContainmentSupported   ContainmentSupport = "supported"
	ContainmentUnsupported ContainmentSupport = "unsupported"
	ContainmentUnknown     ContainmentSupport = "unknown"
)

// ContainmentState is the effective native containment state observed at
// runtime. Configuration and user assertions are not runtime evidence.
type ContainmentState string

const (
	ContainmentEnabled      ContainmentState = "enabled"
	ContainmentDisabled     ContainmentState = "disabled"
	ContainmentStateUnknown ContainmentState = "unknown"
)

// ContainmentObservation records harness containment evidence for audit only.
type ContainmentObservation struct {
	Support  ContainmentSupport
	State    ContainmentState
	Evidence string
}

// Capabilities lists the adapter behavior used by this milestone.
type Capabilities struct {
	InteractiveAsk              bool
	GatedActions                []policy.Action
	DocumentedNativeContainment bool
}

// Request is one normalized, gated harness request. The policy engine receives
// only Event. Harness metadata remains at the adapter and guard boundary.
type Request struct {
	Event        *policy.Event
	ToolName     string
	Containment  ContainmentObservation
	Capabilities Capabilities
}

// ClaudeStyleEvent maps the Claude Code / Codex hook schema — a tool_name plus a
// tool_input object — to a normalized Event. It returns ErrPassthrough for tools
// the policy does not gate. Shared by the claude-code and codex adapters.
func ClaudeStyleEvent(agent, toolName string, toolInput map[string]any) (*policy.Event, error) {
	if toolName == "" {
		return nil, errors.New("missing required tool name")
	}
	ev := &policy.Event{Agent: agent}
	switch toolName {
	case "Bash":
		// The Bash tool contract is a POSIX shell on every platform these
		// agents run on, including Windows, where they use a bundled bash
		// rather than PowerShell.
		command, err := StringField(toolInput, "command", false)
		if err != nil {
			return nil, err
		}
		ev.Action, ev.Command, ev.Shell = policy.ActionExec, command, "posix"
	case "Read":
		path, err := StringField(toolInput, "file_path", false)
		if err != nil {
			return nil, err
		}
		ev.Action, ev.Path = policy.ActionFileRead, path
	case "Write":
		path, err := StringField(toolInput, "file_path", false)
		if err != nil {
			return nil, err
		}
		content, err := StringField(toolInput, "content", true)
		if err != nil {
			return nil, err
		}
		ev.Action, ev.Path, ev.Content = policy.ActionFileWrite, path, content
	case "Edit":
		path, err := StringField(toolInput, "file_path", false)
		if err != nil {
			return nil, err
		}
		content, err := StringField(toolInput, "new_string", true)
		if err != nil {
			return nil, err
		}
		ev.Action, ev.Path, ev.Content = policy.ActionFileWrite, path, content
	case "NotebookEdit":
		path, err := StringField(toolInput, "notebook_path", false)
		if err != nil {
			return nil, err
		}
		content, err := StringField(toolInput, "new_source", true)
		if err != nil {
			return nil, err
		}
		ev.Action, ev.Path, ev.Content = policy.ActionFileWrite, path, content
	case "WebFetch":
		url, err := StringField(toolInput, "url", false)
		if err != nil {
			return nil, err
		}
		ev.Action, ev.URL = policy.ActionNetwork, url
	default:
		// MCP tool calls are named mcp__<server>__<tool>; gate them by name.
		if strings.HasPrefix(toolName, "mcp__") {
			ev.Action, ev.Tool = policy.ActionMCP, toolName
			return ev, nil
		}
		return nil, ErrPassthrough
	}
	return ev, nil
}

var registry = map[string]Adapter{}

// Register makes an adapter available by name. Called from adapter init().
func Register(a Adapter) { registry[a.Name()] = a }

// Get returns the adapter registered under name, or false.
func Get(name string) (Adapter, bool) {
	a, ok := registry[name]
	return a, ok
}

// Names returns the registered adapter names, sorted.
func Names() []string {
	out := make([]string, 0, len(registry))
	for n := range registry {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

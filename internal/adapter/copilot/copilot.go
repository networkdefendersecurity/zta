// Package copilot adapts GitHub Copilot CLI's preToolUse hook to the engine.
// Copilot passes a JSON payload on stdin with camelCase fields (toolName,
// toolArgs) and reads the verdict from a JSON object on stdout:
// {"permissionDecision":"allow|deny|ask","permissionDecisionReason":"..."}.
// Copilot is fail-closed by design (a hook error denies the call); we also exit
// 2 on a deny.
//
// toolArgs key names vary by tool/version, so command and content extraction
// tries the common keys and falls back to all string values — a wrong guess
// must never let a dangerous command through unscanned.
package copilot

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/networkdefendersecurity/zta/internal/adapter"
	"github.com/networkdefendersecurity/zta/internal/policy"
)

func init() { adapter.Register(Adapter{}) }

// Adapter implements adapter.Adapter for Copilot CLI.
type Adapter struct{}

func (Adapter) Name() string { return "copilot" }

type payload struct {
	ToolName  *string        `json:"toolName"`
	ToolArgs  map[string]any `json:"toolArgs"`
	SessionID string         `json:"sessionId"`
	Cwd       string         `json:"cwd"`
}

func (Adapter) Parse(r io.Reader) (*adapter.Request, error) {
	var in payload
	if err := adapter.DecodeJSON(r, &in); err != nil {
		return nil, fmt.Errorf("decode copilot hook payload: %w", err)
	}
	if in.ToolName == nil || *in.ToolName == "" {
		return nil, fmt.Errorf("missing required Copilot toolName")
	}
	toolName := *in.ToolName
	name := strings.ToLower(toolName)
	var ev *policy.Event
	switch {
	case strings.HasPrefix(name, "mcp"):
		ev = &policy.Event{Agent: "copilot", Action: policy.ActionMCP, Tool: toolName}
	case strings.Contains(name, "bash"), strings.Contains(name, "shell"), strings.Contains(name, "exec"), strings.Contains(name, "run"):
		if in.ToolArgs == nil {
			return nil, fmt.Errorf("Copilot exec tool %q has no toolArgs", toolName)
		}
		cmd, found, err := firstString(in.ToolArgs, false, "command", "cmd", "script")
		if err != nil {
			return nil, err
		}
		if !found {
			cmd = allStrings(in.ToolArgs) // fall back: never miss the command text
		}
		if cmd == "" {
			return nil, fmt.Errorf("Copilot exec tool %q has no command text", toolName)
		}
		ev = &policy.Event{Agent: "copilot", Action: policy.ActionExec, Command: cmd}
	case strings.Contains(name, "edit"), strings.Contains(name, "write"), strings.Contains(name, "create"), strings.Contains(name, "patch"):
		if in.ToolArgs == nil {
			return nil, fmt.Errorf("Copilot write tool %q has no toolArgs", toolName)
		}
		path, foundPath, err := firstString(in.ToolArgs, false, "path", "file_path", "filePath", "filename")
		if err != nil {
			return nil, err
		}
		if !foundPath {
			return nil, fmt.Errorf("Copilot write tool %q has no path", toolName)
		}
		content, found, err := firstString(in.ToolArgs, true, "content", "newContent", "new_str", "text")
		if err != nil {
			return nil, err
		}
		if !found {
			content = allStringsExcept(in.ToolArgs, map[string]bool{"path": true, "file_path": true, "filePath": true, "filename": true})
			if content == "" {
				return nil, fmt.Errorf("Copilot write tool %q has no content", toolName)
			}
		}
		ev = &policy.Event{
			Agent:   "copilot",
			Action:  policy.ActionFileWrite,
			Path:    path,
			Content: content,
		}
	case strings.Contains(name, "view"), strings.Contains(name, "read"), strings.Contains(name, "cat"):
		if in.ToolArgs == nil {
			return nil, fmt.Errorf("Copilot read tool %q has no toolArgs", toolName)
		}
		path, found, err := firstString(in.ToolArgs, false, "path", "file_path", "filePath", "filename")
		if err != nil {
			return nil, err
		}
		if !found {
			return nil, fmt.Errorf("Copilot read tool %q has no path", toolName)
		}
		ev = &policy.Event{
			Agent:  "copilot",
			Action: policy.ActionFileRead,
			Path:   path,
		}
	case strings.Contains(name, "fetch"), strings.Contains(name, "web"):
		if in.ToolArgs == nil {
			return nil, fmt.Errorf("Copilot network tool %q has no toolArgs", toolName)
		}
		url, found, err := firstString(in.ToolArgs, false, "url", "uri", "href")
		if err != nil {
			return nil, err
		}
		if !found {
			return nil, fmt.Errorf("Copilot network tool %q has no URL", toolName)
		}
		ev = &policy.Event{
			Agent:  "copilot",
			Action: policy.ActionNetwork,
			URL:    url,
		}
	default:
		return nil, adapter.ErrPassthrough
	}
	ev.Session = in.SessionID
	// Shell stays unknown for the exec branch: the tool name is matched by
	// substring across several shells, and Copilot runs on Windows too.
	ev.Cwd = in.Cwd
	return &adapter.Request{
		Event: ev, ToolName: toolName,
		Containment:  adapter.ContainmentObservation{Support: adapter.ContainmentUnknown, State: adapter.ContainmentStateUnknown},
		Capabilities: adapter.Capabilities{InteractiveAsk: true, GatedActions: []policy.Action{policy.ActionExec, policy.ActionFileRead, policy.ActionFileWrite, policy.ActionNetwork, policy.ActionMCP}},
	}, nil
}

func (Adapter) Respond(stdout, stderr io.Writer, d policy.Decision) (int, error) {
	if d.Permitted() {
		_, err := fmt.Fprintln(stdout, `{"permissionDecision":"allow"}`)
		return 0, err
	}
	verdict, msg := "deny", fmt.Sprintf("zta: blocked by policy [%s/%s]: %s", d.Control, d.Rule, d.Reason)
	if d.Outcome == policy.OutcomeAsk {
		verdict, msg = "ask", fmt.Sprintf("zta: [%s/%s] %s", d.Control, d.Rule, d.Reason)
	}
	out, err := json.Marshal(map[string]string{"permissionDecision": verdict, "permissionDecisionReason": msg})
	if err != nil {
		return 2, err
	}
	_, err = fmt.Fprintln(stdout, string(out))
	if verdict == "ask" {
		return 0, err
	}
	return 2, err
}

func firstString(m map[string]any, allowEmpty bool, keys ...string) (string, bool, error) {
	for _, k := range keys {
		if _, exists := m[k]; !exists {
			continue
		}
		s, err := adapter.StringField(m, k, allowEmpty)
		return s, true, err
	}
	return "", false, nil
}

// allStrings concatenates every string value reachable in m — including values
// nested inside objects and arrays — sorted by key for determinism, so the
// command/content text is matched even when it sits under an unexpected key or
// nesting. A fallback that only scanned top-level strings would let a command
// passed as {"input":{"command":...}} or {"argv":[...]} through unscanned.
func allStrings(m map[string]any) string {
	var parts []string
	collectStrings(m, &parts)
	return strings.Join(parts, " ")
}

func allStringsExcept(m map[string]any, excluded map[string]bool) string {
	filtered := make(map[string]any, len(m))
	for k, v := range m {
		if !excluded[k] {
			filtered[k] = v
		}
	}
	return allStrings(filtered)
}

// collectStrings appends every string reachable from v to out, recursing into
// maps (in sorted key order, for deterministic output) and arrays.
func collectStrings(v any, out *[]string) {
	switch t := v.(type) {
	case string:
		if t != "" {
			*out = append(*out, t)
		}
	case []any:
		for _, e := range t {
			collectStrings(e, out)
		}
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			collectStrings(t[k], out)
		}
	}
}

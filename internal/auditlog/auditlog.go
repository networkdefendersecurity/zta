// Package auditlog appends an attribution record for every gated decision to a
// machine-local JSONL log (controls OA-01 / OA-02). It is best-effort: a logging
// failure never blocks or alters enforcement. It never records file content,
// which may itself be the secret a write rule is blocking.
package auditlog

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/networkdefendersecurity/zta/internal/policy"
)

// maxCommand caps the logged length of a command or URL.
//
// The cap exists so one record stays small enough to append atomically. 4096 is
// PIPE_BUF, the size POSIX guarantees for an atomic append, so a record at this
// bound cannot interleave with a concurrent writer.
//
// It was 512, which clipped about one exec record in ten on a real project. A
// clipped command cannot be re-analyzed later: cutting mid-heredoc or mid-quote
// produces text that fails to parse for a reason that has nothing to do with
// what actually ran, which reads as a parser problem rather than a logging one.
const maxCommand = 4096

// Record is one line of the audit log.
type Record struct {
	Time                string            `json:"time"`
	Adapter             string            `json:"adapter,omitempty"`
	Agent               string            `json:"agent,omitempty"`
	Session             string            `json:"session,omitempty"`
	Action              string            `json:"action"`
	Command             string            `json:"command,omitempty"`
	Path                string            `json:"path,omitempty"`
	URL                 string            `json:"url,omitempty"`
	Tool                string            `json:"tool,omitempty"`
	RequestedTool       string            `json:"requested_tool,omitempty"`
	ContainmentSupport  string            `json:"containment_support,omitempty"`
	ContainmentState    string            `json:"containment_state,omitempty"`
	ContainmentEvidence string            `json:"containment_evidence,omitempty"`
	HookExitCode        *int              `json:"hook_exit_code,omitempty"`
	Redacted            bool              `json:"redacted,omitempty"`
	Digests             map[string]string `json:"digests,omitempty"`
	Decision            string            `json:"decision"` // "allow", "block", or "ask"
	// Degraded records that reachability turned an ask into a block. Without
	// it a prompt nobody could answer is indistinguishable from a policy
	// denial, and a rise in the first is an operations problem, not an attack.
	Degraded string `json:"degraded,omitempty"`
	Control  string `json:"control,omitempty"`
	Rule     string `json:"rule,omitempty"`
	PID      int    `json:"pid"`

	// Shell is the structural view of an exec command. It is observational
	// only and never affects Decision. See ShellShadow.
	Shell *ShellShadow `json:"shell,omitempty"`
}

// Metadata contains adapter and response data that is not part of policy.Event.
type Metadata struct {
	Adapter             string
	RequestedTool       string
	ContainmentSupport  string
	ContainmentState    string
	ContainmentEvidence string
	HookExitCode        *int
}

// Log appends a record for ev/d under the project root. Set ZTA_LOG to a file
// path to redirect the log, or to "off"/"none"/"0" to disable it.
func Log(root string, ev *policy.Event, d policy.Decision, meta Metadata) {
	dest := destination(root)
	if dest == "" {
		return
	}
	rec := Record{
		Time:                time.Now().UTC().Format(time.RFC3339),
		Adapter:             meta.Adapter,
		Agent:               ev.Agent,
		Session:             ev.Session,
		Action:              string(ev.Action),
		Command:             truncate(ev.Command),
		Path:                ev.Path, // path only — never ev.Content
		URL:                 truncate(ev.URL),
		Tool:                ev.Tool,
		RequestedTool:       meta.RequestedTool,
		ContainmentSupport:  meta.ContainmentSupport,
		ContainmentState:    meta.ContainmentState,
		ContainmentEvidence: meta.ContainmentEvidence,
		HookExitCode:        meta.HookExitCode,
		Decision:            decision(d),
		Degraded:            d.Degraded,
		Control:             d.Control,
		Rule:                d.Rule,
		PID:                 os.Getpid(),
	}
	if ev.Action == policy.ActionExec {
		rec.Shell = shellShadow(d.Shell, d.Structural)
	}
	sanitizeRecord(&rec)
	line, err := json.Marshal(rec)
	if err != nil {
		return
	}
	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return
	}
	f, err := openAuditFile(dest)
	if err != nil {
		return
	}
	defer f.Close()
	f.Write(append(line, '\n'))
}

// openAuditFile rejects links and non-regular files. It also compares the
// opened descriptor with the inspected path to detect a replacement race.
func openAuditFile(dest string) (*os.File, error) {
	info, err := os.Lstat(dest)
	if os.IsNotExist(err) {
		return os.OpenFile(dest, os.O_APPEND|os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("audit destination is not a regular file")
	}
	f, err := os.OpenFile(dest, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return nil, err
	}
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		f.Close()
		return nil, fmt.Errorf("audit destination changed while opening")
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func sanitizeRecord(rec *Record) {
	rec.Command = sanitizeField(rec, "command", rec.Command)
	rec.URL = sanitizeField(rec, "url", rec.URL)
	if rec.Shell == nil {
		return
	}
	for i, value := range rec.Shell.Invocations {
		rec.Shell.Invocations[i] = sanitizeField(rec, fmt.Sprintf("shell.invocations.%d", i), value)
	}
	rec.Shell.ParseError = sanitizeField(rec, "shell.parse_error", rec.Shell.ParseError)
	rec.Shell.Truncated = sanitizeField(rec, "shell.truncated", rec.Shell.Truncated)
	for i, value := range rec.Shell.Unresolved {
		rec.Shell.Unresolved[i] = sanitizeField(rec, fmt.Sprintf("shell.unresolved.%d", i), value)
	}
}

func sanitizeField(rec *Record, field, value string) string {
	if value == "" {
		return ""
	}
	safe, changed := redactSensitive(value)
	if !changed {
		return truncate(value)
	}
	rec.Redacted = true
	if rec.Digests == nil {
		rec.Digests = map[string]string{}
	}
	rec.Digests[field] = fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(value)))
	return truncate(safe)
}

// Path returns the resolved audit-log file path for root, or "" when logging is
// disabled (ZTA_LOG=off). It mirrors the destination Log writes to, so readers
// (e.g. `zta log`) and the writer agree on a single location.
func Path(root string) string { return destination(root) }

// destination resolves the log file path, or "" when logging is disabled. The
// default lives under the integrity-protected .zta/ directory so the agent
// cannot tamper with it.
func destination(root string) string {
	if v := os.Getenv("ZTA_LOG"); v != "" {
		switch strings.ToLower(v) {
		case "off", "none", "0", "false":
			return ""
		default:
			return v
		}
	}
	if root == "" {
		root = "."
	}
	return filepath.Join(root, ".zta", "logs", "audit.jsonl")
}

func decision(d policy.Decision) string { return d.Outcome.String() }

func truncate(s string) string {
	if len(s) > maxCommand {
		return s[:maxCommand] + "…"
	}
	return s
}

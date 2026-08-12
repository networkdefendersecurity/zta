// Package policy defines the agent-agnostic security policy model: the
// normalized event an adapter produces, the decision the engine returns, and
// the rule sets that drive it. Secure defaults are compiled into the binary so
// the tool is safe with no config file; an optional JSON file overrides them.
package policy

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"

	"github.com/networkdefendersecurity/zta/internal/shellast"
)

// Action is the normalized class of operation an agent is attempting.
type Action string

const (
	ActionExec      Action = "exec"       // run a shell command
	ActionFileRead  Action = "file_read"  // read a file
	ActionFileWrite Action = "file_write" // create/modify a file
	ActionNetwork   Action = "network"    // fetch a URL (e.g. WebFetch)
	ActionMCP       Action = "mcp"        // invoke an MCP tool
)

// Event is an agent operation normalized into a single shape the engine can
// evaluate regardless of which coding agent produced it. Adapters build these.
type Event struct {
	Action  Action // what kind of operation
	Command string // shell command, for ActionExec
	Path    string // target file, for file actions
	Content string // content being written, for ActionFileWrite
	URL     string // target URL, for ActionNetwork
	Tool    string // tool name, for ActionMCP (e.g. mcp__github__create_issue)
	Agent   string // originating agent, e.g. "claude-code"
	Session string // agent session id, for log attribution (optional)

	// Cwd is the directory the agent is working in. A relative path resolves
	// against it, and against ProjectRoot only when it is empty. Without it a
	// relative path is resolved against the wrong directory once the agent has
	// changed directory, which is wrong in both directions: an escape can land
	// inside the root, and an in-tree path can land outside it.
	Cwd string

	// Argv is the exact argument vector, when the caller has one. The sandbox
	// shim intercepts a real execve and therefore knows argv exactly; rebuilding
	// a command string from it and re-parsing that string only loses quoting.
	// Empty for hook-tier events, which never see argv.
	Argv []string

	// Shell names the language of Command: "posix", "powershell", or "" when
	// unknown. The parser handles POSIX shells only, so it must contribute
	// nothing in either direction for anything else. Parsing PowerShell as
	// POSIX would produce a confident answer about a language it cannot read.
	Shell string

	// PermissionMode is the agent's current permission mode, e.g.
	// "bypassPermissions". It reports whether a human is reachable, which
	// decides whether an Ask outcome can be honored or must degrade to a deny.
	PermissionMode string
}

// Outcome is the engine's verdict. Deny is the zero value.
//
// That choice carries the safety of the type. A Decision nobody filled in
// denies, so a forgotten branch or a zero-valued struct refuses rather than
// permits. It is the same reason shellast.Unresolved is zero. Two booleans
// would make four states, one of which (allow and ask together) is illegal, so
// this is one enum instead.
type Outcome int

const (
	// OutcomeDeny is the zero value: refuse the operation.
	OutcomeDeny Outcome = iota
	// OutcomeAllow permits it.
	OutcomeAllow
	// OutcomeAsk puts the decision to a human. Where no human is reachable it
	// degrades to a deny, never to an allow: an agent that could turn Ask into
	// Allow would only have to make a command unreadable to get it run.
	OutcomeAsk
)

func (o Outcome) String() string {
	switch o {
	case OutcomeAllow:
		return "allow"
	case OutcomeAsk:
		return "ask"
	}
	return "block"
}

// Decision is the engine's verdict on an Event.
type Decision struct {
	Outcome Outcome // deny (zero), allow, or ask
	Reason  string  // human-readable explanation when blocked
	Control string  // zero-trust control id, e.g. "AC-01"
	Rule    string  // name of the rule that matched

	// Shell is the structural analysis this verdict was reached with, for exec
	// events. It is diagnostic: nothing compares it, and it is nil when the
	// event is not an exec or the command did not parse.
	//
	// It rides on the Decision so the audit log records the analysis that
	// decided, not a second one run afterwards with possibly different limits.
	// The log is the artifact used to defend a block after an incident, so it
	// must describe the reasoning that actually happened.
	Shell *shellast.Result

	// Structural records what the text rules and the structural rules each
	// concluded, including a veto the structural rules would apply. In shadow
	// mode it is the only trace they leave. Diagnostic; nothing compares it.
	Structural *StructuralReport

	// Degraded is set when reachability turned an Ask into a Deny, e.g.
	// "ask->deny". Without it the log cannot tell a policy denial from a
	// prompt nobody was there to answer, and a rise in the second is an
	// operational problem rather than an attack.
	Degraded string
}

// Permitted reports whether the operation may proceed. Ask is not permission:
// it is a question, and a caller that cannot ask must not read it as a yes.
func (d Decision) Permitted() bool { return d.Outcome == OutcomeAllow }

// Rule is a single named regex check tied to a control. The compiled form is
// cached after Compile.
type Rule struct {
	Name    string `json:"name"`
	Pattern string `json:"pattern"`
	Control string `json:"control"`
	Reason  string `json:"reason"`

	re *regexp.Regexp
}

// Match reports whether s matches the rule's compiled pattern.
func (r *Rule) Match(s string) bool { return r.re != nil && r.re.MatchString(s) }

// MatchAny returns the first rule in the set that matches s, or nil. An empty
// subject never matches.
//
// This lives here rather than in one gate because more than one gate asks the
// question. A second copy is how two gates start answering it differently, and
// a divergence between gates moves a bypass next door rather than closing it.
func MatchAny(rules []*Rule, s string) *Rule {
	if s == "" {
		return nil
	}
	for _, r := range rules {
		if r.Match(s) {
			return r
		}
	}
	return nil
}

// Block builds the blocking decision a matched rule produces.
func Block(r *Rule) Decision {
	return Decision{Outcome: OutcomeDeny, Rule: r.Name, Control: r.Control, Reason: r.Reason}
}

// Policy is the full set of rules the engine enforces, plus the project root
// used to scope policy-integrity protection to this repo (not every .claude/
// directory on disk).
type Policy struct {
	DenyExec      []*Rule `json:"deny_exec"`      // blocked shell commands
	DenyPath      []*Rule `json:"deny_path"`      // files off-limits to any access
	ProtectWrite  []*Rule `json:"protect_write"`  // paths write-protected within the project
	SecretContent []*Rule `json:"secret_content"` // secret patterns blocked from being written
	DenyNetwork   []*Rule `json:"deny_network"`   // blocked fetch URLs (SSRF, scheme escapes)
	DenyMCP       []*Rule `json:"deny_mcp"`       // MCP tool names denied even within an allow-listed server

	// AllowMCP is the MCP allow-list. MCP is default-closed: a tool call is
	// permitted only if its name matches a rule here. Empty (the default)
	// blocks every MCP call. Populate it per repo to name the servers/tools
	// this agent is trusted to use, e.g. `^mcp__github__`.
	AllowMCP []*Rule `json:"allow_mcp"`

	// DenyCommand holds the structural rules, matched against parsed argv
	// instead of raw command text. Kept in its own key so that a repo which
	// overrides DenyExec does not silently discard these as well.
	DenyCommand []*CommandRule `json:"deny_command"`

	// Structural selects off, shadow, or enforce. Shadow runs the analysis and
	// records both engines' opinions without moving a verdict, which is how the
	// data to justify enforce gets collected. ZTA_STRUCTURAL overrides this.
	Structural string `json:"structural"`

	// DisableRules switches off rules by name, in any set. A structural rule
	// that misfires on one repo needs an answer that is not "downgrade zta".
	DisableRules []string `json:"disable_rules"`

	// RestrictDeletesToRoot enables the OperandOutsideRoot condition, denying a
	// recursive delete whose target resolves outside ProjectRoot. Off by
	// default, and for the same reason as RestrictWritesToRoot: deleting
	// outside the tree is ordinary in a container or in CI.
	RestrictDeletesToRoot bool `json:"restrict_deletes_to_root"`

	// RestrictWritesToRoot denies every file write that resolves outside
	// ProjectRoot, rather than only the paths ProtectWrite names. Off by
	// default: it is a stricter posture than the deny-list the rest of the
	// policy uses, and turning it on for existing installs would break writes
	// those repos rely on. Opt in per repo via zta.json.
	RestrictWritesToRoot bool `json:"restrict_writes_to_root"`

	// AllowWriteOutside lists exceptions to RestrictWritesToRoot, matched
	// against the canonicalized destination path. Unlike every other rule set
	// here, these rules *weaken* the policy — a broad pattern (".*") silently
	// disables the restriction. Inert while RestrictWritesToRoot is off.
	AllowWriteOutside []*Rule `json:"allow_write_outside"`

	// ProjectRoot scopes ProtectWrite to this directory. Set at runtime, never
	// serialized.
	ProjectRoot string `json:"-"`

	// PolicyPath is the absolute path of the JSON policy file currently in
	// effect (the file --policy/ZTA_POLICY pointed Load at), or "" when
	// running on compiled-in defaults. Set at runtime, never serialized. The
	// engine uses it to protect the file a repo is trusting from being
	// rewritten by the very agent it constrains — e.g. an agent editing its
	// own AllowMCP to grant itself an MCP server. Unlike ProjectRoot, it is
	// not scoped to any directory: the active policy file is the trust
	// anchor no matter where it lives.
	PolicyPath string `json:"-"`
}

// Compile prepares all rule regexes for matching and drops any rule named in
// DisableRules. Call once after loading.
//
// A rule set missing from the loop below silently never matches, because
// Rule.Match requires a compiled pattern. Add any new set here.
func (p *Policy) Compile() error {
	sets := []*[]*Rule{
		&p.DenyExec, &p.DenyPath, &p.ProtectWrite, &p.SecretContent,
		&p.DenyNetwork, &p.DenyMCP, &p.AllowMCP, &p.AllowWriteOutside,
	}
	for _, set := range sets {
		kept := (*set)[:0]
		for _, r := range *set {
			if p.Disabled(r.Name) {
				continue
			}
			re, err := regexp.Compile(r.Pattern)
			if err != nil {
				return fmt.Errorf("rule %q: invalid pattern: %w", r.Name, err)
			}
			r.re = re
			kept = append(kept, r)
		}
		*set = kept
	}
	kept := p.DenyCommand[:0]
	for _, r := range p.DenyCommand {
		if !p.Disabled(r.Name) {
			kept = append(kept, r)
		}
	}
	p.DenyCommand = kept
	return nil
}

// Load returns the embedded default policy, overlaid with any rule sets present
// in the JSON file at path. An empty path (or a missing file when optional)
// yields the defaults. The returned policy is compiled and ready to use.
func Load(path string, optional bool) (*Policy, error) {
	p := Default()
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			if optional && os.IsNotExist(err) {
				return p, p.Compile()
			}
			return nil, err
		}
		// Unmarshal over the defaults: any rule set the file specifies replaces
		// that default set; sets it omits are kept.
		if err := json.Unmarshal(b, p); err != nil {
			return nil, fmt.Errorf("parse policy %s: %w", path, err)
		}
	}
	return p, p.Compile()
}

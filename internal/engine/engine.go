// Package engine evaluates a normalized policy.Event against a policy.Policy and
// returns a verdict. It is pure and agent-agnostic: all agent-specific parsing
// happens in adapters before this point. Default verdict is allow; rules block.
package engine

import (
	"path/filepath"
	"strings"

	"github.com/networkdefendersecurity/zta/internal/policy"
)

// Evaluate returns the policy decision for an event. The order mirrors the
// original guard set: command rules for exec, then file rules for read/write.
func Evaluate(p *policy.Policy, e *policy.Event) policy.Decision {
	switch e.Action {
	case policy.ActionExec:
		if d, blocked := matchSet(p.DenyExec, e.Command); blocked {
			return d
		}

	case policy.ActionFileRead, policy.ActionFileWrite:
		// Every path rule matches the canonicalized destination, so ../
		// traversal and symlink indirection cannot hide it (audit finding F9).
		root := resolveRoot(p.ProjectRoot)
		path := resolvePath(e.Path, root)
		if d, blocked := secretFile(path); blocked {
			return d
		}
		if d, blocked := matchSet(p.DenyPath, path); blocked {
			return d
		}
		if e.Action == policy.ActionFileWrite {
			if d, blocked := protectedWrite(p, path, root); blocked {
				return d
			}
			if d, blocked := policyFileTamper(p, path); blocked {
				return d
			}
			if d, blocked := outsideRoot(p, path, root); blocked {
				return d
			}
			if d, blocked := matchSet(p.SecretContent, e.Content); blocked {
				return d
			}
		}

	case policy.ActionNetwork:
		if d, blocked := matchSet(p.DenyNetwork, e.URL); blocked {
			return d
		}

	case policy.ActionMCP:
		if d, blocked := matchSet(p.DenyMCP, e.Tool); blocked {
			return d
		}
		if d, blocked := mcpNotAllowed(p, e.Tool); blocked {
			return d
		}
	}
	return policy.Decision{Allow: true}
}

// matchAny returns the first rule in the set that matches s, or nil. An empty
// subject never matches.
func matchAny(rules []*policy.Rule, s string) *policy.Rule {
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

// matchSet returns a blocking decision for the first rule that matches s.
func matchSet(rules []*policy.Rule, s string) (policy.Decision, bool) {
	if r := matchAny(rules, s); r != nil {
		return block(r), true
	}
	return policy.Decision{}, false
}

// secretFile blocks dotenv files by basename, allowing the conventional
// template suffixes. Lookahead isn't available in RE2, so this is done in code.
func secretFile(path string) (policy.Decision, bool) {
	if path == "" {
		return policy.Decision{}, false
	}
	base := filepath.Base(path)
	switch base {
	case ".env.example", ".env.sample", ".env.template":
		return policy.Decision{}, false
	}
	if base == ".env" || strings.HasPrefix(base, ".env.") {
		return policy.Decision{
			Allow:   false,
			Rule:    "secret-file",
			Control: "IA-02",
			Reason:  "access to secret file: " + base,
		}, true
	}
	return policy.Decision{}, false
}

// protectedWrite blocks writes to integrity-protected paths, but only when the
// path resolves inside the project root. This keeps the guard from protecting
// unrelated .claude/ or .git/ directories elsewhere on disk. Both arguments are
// already canonicalized by Evaluate.
func protectedWrite(p *policy.Policy, path, root string) (policy.Decision, bool) {
	for _, r := range p.ProtectWrite {
		if r.Match(path) && withinProject(path, root) {
			return block(r), true
		}
	}
	return policy.Decision{}, false
}

// policyFileTamper blocks writes to the JSON policy file currently in effect
// (PolicyPath, set from --policy/ZTA_POLICY). Without this, an agent could
// edit the very file that defines what it is allowed to do — e.g. adding
// itself to AllowMCP — and have the change take effect on its next tool call,
// since the guard reloads the policy fresh on every invocation; nothing
// caches the file it was launched with. Unlike protectedWrite, this check is
// not scoped to the project root: the policy file is the trust anchor no
// matter where it lives, and ProtectWrite's `.claude/`/`.zta/` patterns only
// catch it when it happens to sit in one of those directories — a bare
// `zta.json` at the project root, the common case `zta init --policy`
// scaffolds, does not match either pattern.
func policyFileTamper(p *policy.Policy, path string) (policy.Decision, bool) {
	if p.PolicyPath == "" || path == "" {
		return policy.Decision{}, false
	}
	if path != resolveRoot(p.PolicyPath) {
		return policy.Decision{}, false
	}
	return policy.Decision{
		Allow:   false,
		Rule:    "policy-file-integrity",
		Control: "IR-01",
		Reason:  "the active policy file is integrity-protected; changes go through human review: " + path,
	}, true
}

// outsideRoot blocks writes whose destination resolves outside the project
// root, when the repo has opted into RestrictWritesToRoot. This is the one
// allow-list check in the engine: the project tree is permitted and everything
// else is denied unless an AllowWriteOutside rule names it.
//
// Coverage is bounded by what reaches the engine as a file_write event — a
// declared write tool call. Writes performed inside a shell command are seen
// only as exec text, and adapters that carry no destination path (Codex
// apply_patch) produce no path to check. See "Honest limits" in the README.
func outsideRoot(p *policy.Policy, path, root string) (policy.Decision, bool) {
	if !p.RestrictWritesToRoot {
		return policy.Decision{}, false
	}
	if root == "" || !filepath.IsAbs(root) {
		// Enabled but unusable. Failing open would leave the repo believing it
		// has a restriction it does not have, so this blocks and says why.
		return policy.Decision{
			Allow:   false,
			Rule:    "outside-project-root",
			Control: "AC-01",
			Reason:  "restrict_writes_to_root is enabled but no absolute project root is set",
		}, true
	}
	if path == "" {
		// No destination to judge. An adapter-level gap, not a decision.
		return policy.Decision{}, false
	}
	if withinProject(path, root) {
		return policy.Decision{}, false
	}
	if matchAny(p.AllowWriteOutside, path) != nil {
		return policy.Decision{}, false
	}
	return policy.Decision{
		Allow:   false,
		Rule:    "outside-project-root",
		Control: "AC-01",
		Reason:  "write outside the project root: " + path,
	}, true
}

// mcpNotAllowed blocks MCP tool calls that are not explicitly allow-listed.
// Unlike every other action, mcp is default-closed: MCP server capabilities
// vary too widely for a fixed block-list to be safe, so the engine requires
// each tool to be named in AllowMCP before it runs (control AC-02, least
// privilege). An empty or unset Tool never matches (matchAny), so it is
// blocked too — there is nothing to allow-list against.
func mcpNotAllowed(p *policy.Policy, tool string) (policy.Decision, bool) {
	if matchAny(p.AllowMCP, tool) != nil {
		return policy.Decision{}, false
	}
	return policy.Decision{
		Allow:   false,
		Rule:    "mcp-not-allow-listed",
		Control: "AC-02",
		Reason:  "MCP tool not in the allow-list: " + tool,
	}, true
}

// withinProject reports whether path is inside root. Relative paths are assumed
// to be within the working tree. An empty root disables scoping (match anywhere).
//
// Note the polarity: this default is fail-closed for a deny-list caller like
// protectedWrite, and would be fail-open for an allow-list caller. Callers that
// invert the question must resolve the path first (see resolvePath) so no
// relative path ever reaches this function.
func withinProject(path, root string) bool {
	if !filepath.IsAbs(path) || root == "" {
		return true
	}
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// resolvePath canonicalizes an agent-supplied path into the same namespace as
// resolveRoot's output: relative paths are joined to root, the result is
// cleaned (collapsing ../ traversal), and symlinks are resolved. Without this
// the engine matches the raw string the agent chose to send, so `../../etc/x`
// and a symlink into .git/ both slip past path-scoped rules.
//
// Best-effort by design: if nothing can be resolved the cleaned path is
// returned, which is never weaker than the un-cleaned original.
func resolvePath(path, root string) string {
	if path == "" {
		return ""
	}
	if !filepath.IsAbs(path) {
		if root == "" {
			return filepath.Clean(path) // nothing to resolve against
		}
		path = filepath.Join(root, path)
	}
	return evalSymlinks(filepath.Clean(path))
}

// resolveRoot canonicalizes the project root once, so comparisons in
// withinProject happen between two paths in the same namespace. Without it a
// root under a symlinked parent (/home -> /mnt/home) would never contain any
// resolved path.
func resolveRoot(root string) string {
	if root == "" {
		return ""
	}
	if !filepath.IsAbs(root) {
		abs, err := filepath.Abs(root)
		if err != nil {
			return filepath.Clean(root)
		}
		root = abs
	}
	return evalSymlinks(filepath.Clean(root))
}

// evalSymlinks resolves symlinks in path. The target of a write usually does
// not exist yet, so EvalSymlinks is applied to the deepest existing ancestor
// and the remaining components are re-joined onto the result.
func evalSymlinks(path string) string {
	rest := ""
	for cur := path; ; {
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			return filepath.Join(resolved, rest)
		}
		parent := filepath.Dir(cur)
		if parent == cur { // reached the filesystem root or "."
			return path
		}
		rest = filepath.Join(filepath.Base(cur), rest)
		cur = parent
	}
}

func block(r *policy.Rule) policy.Decision {
	return policy.Decision{Allow: false, Rule: r.Name, Control: r.Control, Reason: r.Reason}
}

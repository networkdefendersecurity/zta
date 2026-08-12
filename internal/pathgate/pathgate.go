// Package pathgate canonicalizes a filesystem path and decides whether policy
// permits reading or writing it.
//
// It exists because more than one gate asks that question. The file gate asks
// it about a declared tool call. The shell gate asks it about a redirect target
// and a command operand. The MCP gate will ask it too. Each gate holding its
// own copy of the answer is how a bypass moves next door rather than closing:
// fix the traversal check in one place and the other still resolves `../`
// against the wrong directory.
//
// So the shared unit here is the whole sequence, not only the canonicalizer.
// CheckRead and CheckWrite run exactly the checks the file gate runs, in
// exactly its order, and every caller gets the same verdict for the same path.
//
// Callers pass a raw path. Resolution happens inside, on purpose: WithinProject
// treats a relative path as in-tree, which is fail-closed for a deny-list
// caller and fail-open for an allow-list caller, so a caller that forgets to
// resolve first opens a hole. Making that impossible is worth the repeated work.
package pathgate

import (
	"path/filepath"
	"strings"

	"github.com/networkdefendersecurity/zta/internal/policy"
)

// CheckRead runs the checks that apply to any path, read or write. It reports
// a blocking decision and true, or the zero Decision and false.
//
// rawPath is uncanonicalized. base is the agent's working directory, used to
// resolve a relative path; it falls back to root when empty. root is the
// uncanonicalized project root.
func CheckRead(p *policy.Policy, rawPath, base, root string) (policy.Decision, bool) {
	path, _ := resolve(rawPath, base, root)
	return checkReadResolved(p, path)
}

// CheckWrite runs CheckRead's checks and then the write-only ones, in the order
// the file gate uses. A redirect target and a declared write reach identical
// checks through this function.
func CheckWrite(p *policy.Policy, rawPath, base, root string) (policy.Decision, bool) {
	if d, blocked := CheckProtected(p, rawPath, base, root); blocked {
		return d, true
	}
	path, resolvedRoot := resolve(rawPath, base, root)
	return outsideRoot(p, path, resolvedRoot)
}

// CheckProtected asks whether this path is protected by identity: it is a
// secret, a denied path, an integrity-protected file, or the active policy
// file. It deliberately leaves out the RestrictWritesToRoot confinement check.
//
// The two questions are separate policy. "Is this file protected" is always on.
// "May writes leave the project tree" is opt-in, and deletes have their own
// opt-in (RestrictDeletesToRoot), so a command rule asking about an operand
// must not pick up the write flag's confinement by accident.
func CheckProtected(p *policy.Policy, rawPath, base, root string) (policy.Decision, bool) {
	path, resolvedRoot := resolve(rawPath, base, root)
	if d, blocked := checkReadResolved(p, path); blocked {
		return d, true
	}
	if d, blocked := protectedWrite(p, path, resolvedRoot); blocked {
		return d, true
	}
	return policyFileTamper(p, path)
}

// CheckSubtree is CheckProtected for an operand that names a whole subtree.
//
// `rm -rf .claude/` destroys every protected file underneath, but the
// directory's own path does not match a rule written for the files in it:
// ProtectWrite's pattern ends in a separator, and canonicalizing strips the
// trailing one. Asking about a representative child answers the question the
// operand actually poses, which is what happens to the contents.
func CheckSubtree(p *policy.Policy, rawPath, base, root string) (policy.Decision, bool) {
	if d, blocked := CheckProtected(p, rawPath, base, root); blocked {
		return d, true
	}
	return CheckProtected(p, filepath.Join(rawPath, "*"), base, root)
}

// resolve canonicalizes the path and the root together, so containment is
// compared between two paths in one namespace.
func resolve(rawPath, base, root string) (path, resolvedRoot string) {
	resolvedRoot = ResolveRoot(root)
	return ResolvePath(rawPath, ResolveRoot(base), resolvedRoot), resolvedRoot
}

func checkReadResolved(p *policy.Policy, path string) (policy.Decision, bool) {
	if d, blocked := secretFile(path); blocked {
		return d, true
	}
	if r := policy.MatchAny(p.DenyPath, path); r != nil {
		return policy.Block(r), true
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
			Outcome: policy.OutcomeDeny,
			Rule:    "secret-file",
			Control: "IA-02",
			Reason:  "access to secret file: " + base,
		}, true
	}
	return policy.Decision{}, false
}

// protectedWrite blocks writes to integrity-protected paths, but only when the
// path resolves inside the project root. This keeps the guard from protecting
// unrelated .claude/ or .git/ directories elsewhere on disk.
func protectedWrite(p *policy.Policy, path, root string) (policy.Decision, bool) {
	for _, r := range p.ProtectWrite {
		if r.Match(path) && WithinProject(path, root) {
			return policy.Block(r), true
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
	if path != ResolveRoot(p.PolicyPath) {
		return policy.Decision{}, false
	}
	return policy.Decision{
		Outcome: policy.OutcomeDeny,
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
// Coverage is bounded by what reaches the engine as a write. Writes performed
// inside a shell command are seen only as exec text, and adapters that carry no
// destination path (Codex apply_patch) produce no path to check. See "Honest
// limits" in the README.
func outsideRoot(p *policy.Policy, path, root string) (policy.Decision, bool) {
	if !p.RestrictWritesToRoot {
		return policy.Decision{}, false
	}
	if root == "" || !filepath.IsAbs(root) {
		// Enabled but unusable. Failing open would leave the repo believing it
		// has a restriction it does not have, so this blocks and says why.
		return policy.Decision{
			Outcome: policy.OutcomeDeny,
			Rule:    "outside-project-root",
			Control: "AC-01",
			Reason:  "restrict_writes_to_root is enabled but no absolute project root is set",
		}, true
	}
	if path == "" {
		// No destination to judge. An adapter-level gap, not a decision.
		return policy.Decision{}, false
	}
	if WithinProject(path, root) {
		return policy.Decision{}, false
	}
	if policy.MatchAny(p.AllowWriteOutside, path) != nil {
		return policy.Decision{}, false
	}
	return policy.Decision{
		Outcome: policy.OutcomeDeny,
		Rule:    "outside-project-root",
		Control: "AC-01",
		Reason:  "write outside the project root: " + path,
	}, true
}

// WithinProject reports whether path is inside root. Relative paths are assumed
// to be within the working tree. An empty root disables scoping (match anywhere).
//
// Note the polarity: this default is fail-closed for a deny-list caller like
// protectedWrite, and would be fail-open for an allow-list caller. Callers that
// invert the question must resolve the path first (see ResolvePath) so no
// relative path ever reaches this function.
func WithinProject(path, root string) bool {
	if !filepath.IsAbs(path) || root == "" {
		return true
	}
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// ResolvePath canonicalizes path. A relative path is joined to base, which is
// the agent's working directory when it reported one and the project root
// otherwise. Resolving against the root when the agent has changed directory is
// wrong in both directions: an escape can land inside the root and be allowed,
// and an in-tree path can land outside it and be denied.
func ResolvePath(path, base, root string) string {
	if path == "" {
		return ""
	}
	if base == "" {
		base = root
	}
	if !filepath.IsAbs(path) {
		if base == "" {
			return filepath.Clean(path) // nothing to resolve against
		}
		path = filepath.Join(base, path)
	}
	return EvalSymlinks(filepath.Clean(path))
}

// ResolveRoot canonicalizes a directory the same way ResolvePath canonicalizes
// a target, so containment is compared between two paths in one namespace.
func ResolveRoot(root string) string {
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
	return EvalSymlinks(filepath.Clean(root))
}

// EvalSymlinks resolves symlinks in the deepest existing ancestor of path and
// rejoins the remainder. A write target does not exist yet, so resolving the
// whole path would fail and leave the link unresolved (audit finding F9).
func EvalSymlinks(path string) string {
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

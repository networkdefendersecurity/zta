package engine

import (
	"path/filepath"
	"runtime"
	"strings"

	"github.com/networkdefendersecurity/zta/internal/pathgate"
	"github.com/networkdefendersecurity/zta/internal/policy"
	"github.com/networkdefendersecurity/zta/internal/shellast"
)

// argvUnion matches the text rules against each invocation's joined argv, so a
// multi-token user rule survives quoting: `sh -c 'terraform'" apply"` still
// trips `terraform[[:space:]]+apply`.
//
// It may only add a deny. Joining argv back into a string reintroduces the
// code/data confusion parsing removes, and is tolerable only because the raw
// command is matched against the same rules anyway. Vetoed rules are skipped,
// or a cleared false positive would come straight back through the join.
func argvUnion(p *policy.Policy, res *shellast.Result, vetoed map[string]bool) *policy.Rule {
	if res == nil {
		return nil
	}
	for _, in := range res.Invocations {
		args, ok := in.Args()
		if !ok || len(args) == 0 {
			continue
		}
		joined := strings.Join(args, " ")
		for _, r := range p.DenyExec {
			if !vetoed[r.Name] && r.Match(joined) {
				return r
			}
		}
	}
	return nil
}

// structuralApplies reports whether a POSIX parse describes this command's
// language. An empty Shell means the adapter could not tell, which off Windows
// still means POSIX. On Windows it could be PowerShell, and a wrong parse there
// could feed the veto, the one direction that turns a block into an allow.
func structuralApplies(e *policy.Event) bool {
	switch e.Shell {
	case "posix":
		return true
	case "":
		return runtime.GOOS != "windows"
	default:
		return false
	}
}

// structuralVerdict is what the structural rules concluded about one command.
type structuralVerdict struct {
	// Violated names the rules that found their condition.
	Violated []*policy.CommandRule
	// Vetoes names the DenyExec rules every claiming rule proved clean, so the
	// deny may be overturned.
	Vetoes map[string]bool
	// Ask is a rule that guards this command but could not read the position
	// it guards, e.g. `rm -rf "$T"`. The target may well be the dangerous one,
	// and no analysis will ever say, so a human decides. AskWhy is why it was
	// unreadable; a rise in one reason is a signal rather than noise.
	Ask    *policy.CommandRule
	AskWhy string
	// Redirect is a blocking decision from a write redirect, e.g. a shell
	// command writing to a path the file gate would refuse.
	Redirect *policy.Decision
	// ArgvHit is a DenyExec rule that the joined resolved argv matches. It is
	// set only when the raw text did not already match, so it names a rule that
	// quoting had been defeating.
	ArgvHit *policy.Rule
}

var wrapperBoundaryRule = &policy.CommandRule{
	Name:    "wrapper-boundary-unresolved",
	Control: "AC-01",
	Reason:  "wrapper option grammar does not reveal a safe command boundary",
}

var shellAnalysisRule = &policy.CommandRule{
	Name:    "shell-analysis-incomplete",
	Control: "AC-01",
	Reason:  "shell command analysis is incomplete",
}

var redirectTargetRule = &policy.CommandRule{
	Name:    "redirect-target-unresolved",
	Control: "AC-01",
	Reason:  "write redirect target is unresolved",
}

var cwdChangeRule = &policy.CommandRule{
	Name:    "shell-cwd-uncertain",
	Control: "AC-01",
	Reason:  "a shell directory change makes a later relative path uncertain",
}

// redirectWrite checks every write redirect against the path rules a declared
// write reaches. A redirect never appears in argv, so `echo x > /etc/hosts` was
// otherwise just exec text. Only a resolved target is checked: an unresolved
// one cannot be canonicalized, and guessing a path makes a wrong verdict.
func redirectWrite(p *policy.Policy, e *policy.Event, res *shellast.Result) (*policy.Decision, string) {
	if res == nil {
		return nil, ""
	}
	for _, in := range res.Invocations {
		for _, rd := range in.Redirects {
			if !rd.IsWrite() {
				continue
			}
			if rd.Target.Resolution != shellast.Resolved || rd.Target.Raw == "" {
				why := rd.Target.Reason
				if why == "" {
					why = "unresolved-target"
				}
				return nil, why
			}
			if d, blocked := pathgate.CheckWrite(p, rd.Target.Raw, e.Cwd, p.ProjectRoot); blocked {
				return &d, ""
			}
		}
	}
	return nil, ""
}

// evalStructural runs every structural rule over the parsed command.
//
// It reaches a Proof per rule rather than a boolean. ProofViolated unions with
// the regex verdict. ProofClean may overturn a paired regex deny. ProofUnknown
// changes nothing, which is what keeps a confused analyzer from deciding.
func evalStructural(p *policy.Policy, e *policy.Event, res *shellast.Result) structuralVerdict {
	v := structuralVerdict{Vetoes: map[string]bool{}}
	if res == nil || !structuralApplies(e) {
		return v
	}
	if !res.Complete() {
		why := res.TruncReason
		if res.ParseError != "" {
			why = "parse-error"
		}
		if why == "" {
			why = "incomplete-analysis"
		}
		v.Ask, v.AskWhy = shellAnalysisRule, why
	}
	root := pathgate.ResolveRoot(p.ProjectRoot)
	base := pathgate.ResolveRoot(e.Cwd)
	if base == "" {
		base = root
	}
	if why := wrapperBoundaryIssue(res); why != "" && v.Ask == nil {
		v.Ask, v.AskWhy = wrapperBoundaryRule, why
	}
	// A text rule may be overturned only when every structural rule that claims
	// it comes back clean. With more than one claimant, vetoing on the first
	// clean answer would discard the others: one rule proving "no sed -i writes
	// here" says nothing about whether an rm does.
	claimed, cleared := map[string]int{}, map[string]int{}
	for _, r := range p.DenyCommand {
		pr, why := prove(p, r, res, base, root)
		for _, name := range r.Vetoes {
			claimed[name]++
			if pr == policy.ProofClean {
				cleared[name]++
			}
		}
		switch pr {
		case policy.ProofViolated:
			v.Violated = append(v.Violated, r)
		case policy.ProofUnknown:
			if why != "" && v.Ask == nil {
				v.Ask, v.AskWhy = r, why
			}
		}
	}
	for name, n := range claimed {
		if cleared[name] == n {
			v.Vetoes[name] = true
		}
	}
	var redirectWhy string
	v.Redirect, redirectWhy = redirectWrite(p, e, res)
	if redirectWhy != "" && v.Ask == nil {
		v.Ask, v.AskWhy = redirectTargetRule, redirectWhy
	}
	if why := cwdChangeIssue(p, res); why != "" && v.Ask == nil {
		v.Ask, v.AskWhy = cwdChangeRule, why
	}
	v.ArgvHit = argvUnion(p, res, v.Vetoes)
	return v
}

// cwdChangeIssue detects relative path checks after a directory-changing shell
// builtin. It does not simulate shell state. A human decides when the static
// hook cwd is no longer a safe base for a later path-sensitive operation.
func cwdChangeIssue(p *policy.Policy, res *shellast.Result) string {
	changed := false
	for _, in := range res.Invocations {
		name, ok := in.Name()
		if !ok {
			continue
		}
		base := filepath.Base(name)
		if base == "cd" || base == "pushd" || base == "popd" {
			changed = true
			continue
		}
		if !changed {
			continue
		}
		for _, rd := range in.Redirects {
			if rd.IsWrite() && rd.Target.Resolution == shellast.Resolved && rd.Target.Raw != "" && !filepath.IsAbs(rd.Target.Raw) {
				return base + ":relative-redirect"
			}
		}
		if !pathSensitiveCommand(p, base) {
			continue
		}
		for _, arg := range in.Argv[1:] {
			if arg.Resolution == shellast.Resolved && arg.Raw != "" && !strings.HasPrefix(arg.Raw, "-") && !filepath.IsAbs(arg.Raw) {
				return base + ":relative-operand"
			}
		}
	}
	return ""
}

func pathSensitiveCommand(p *policy.Policy, name string) bool {
	for _, rule := range p.DenyCommand {
		if matchesCommand(rule, name) && (rule.BroadTarget || rule.OperandOutsideRoot || rule.OperandWrites) {
			return true
		}
	}
	return false
}

func wrapperBoundaryIssue(res *shellast.Result) string {
	for _, in := range res.Invocations {
		for _, arg := range in.Argv {
			if strings.HasPrefix(arg.Reason, "unknown-wrapper-option:") ||
				strings.HasPrefix(arg.Reason, "missing-wrapper-option-value:") ||
				strings.HasPrefix(arg.Reason, "unresolved-wrapper-option-value:") ||
				strings.HasPrefix(arg.Reason, "unsupported-wrapper-mode:") {
				return arg.Reason
			}
		}
	}
	return ""
}

// prove decides what the rule established about the command, and why it could
// not decide when that is the answer.
//
// ProofClean is an affirmative finding, not an absence of complaint: every
// invocation was readable and none is the thing this rule guards against. An
// unresolved word blocks the proof only in a position the rule cares about,
// which is what lets `git commit -m "$MSG"` come back clean.
//
// The reason is set only when that guarded position was itself unreadable, and
// it is what separates a question from a shrug. `rm -rf "$T"` is a delete whose
// target nobody can read, so a human decides; `npm run build` is merely opaque,
// and prompting on it would train people to click through.
func prove(p *policy.Policy, r *policy.CommandRule, res *shellast.Result, base, root string) (policy.Proof, string) {
	// A truncated walk or a failed parse describes only part of the command,
	// so nothing can be proven absent from it.
	if !res.Complete() {
		return policy.ProofUnknown, ""
	}
	provable := true
	askWhy := ""
	for _, in := range res.Invocations {
		name, ok := in.Name()
		if !ok {
			// An unreadable command name could be anything, including this one.
			if len(in.Argv) > 0 {
				provable = false
			}
			continue
		}
		// A command that runs code this package never saw cannot be cleared.
		// `awk 'BEGIN{system("rm -rf /")}'` has no delete in its argv and
		// deletes anyway, so reading its argv proves nothing about it.
		if opaqueExecutor(in) {
			provable = false
		}
		if !matchesCommand(r, filepath.Base(name)) {
			continue // a different command; this rule has no opinion on it
		}
		if len(r.AnyFlag) > 0 && !hasAnyFlag(r, in) {
			continue
		}
		hit, certain, why := targetHit(p, r, in, base, root)
		if hit {
			return policy.ProofViolated, ""
		}
		if !certain {
			provable = false
			if askWhy == "" {
				askWhy = why
			}
		}
	}
	if !provable {
		return policy.ProofUnknown, askWhy
	}
	return policy.ProofClean, ""
}

// opaqueAlways are commands that run code the analyzer cannot see. Their
// payload is a script, a remote shell, or a build step whose real work lives in
// another file, so "no invocation here is a delete" says nothing about what
// they will actually do.
//
// This list only ever blocks a veto. It cannot cause a denial, so erring wide
// costs a false positive that stays unfixed, never a bypass.
var opaqueAlways = map[string]bool{
	// remote execution
	"ssh": true, "scp": true, "rsync": true, "telnet": true,
	// interpreters: a script path or -e runs arbitrary code
	"awk": true, "gawk": true, "mawk": true, "perl": true, "ruby": true,
	"php": true, "tclsh": true, "lua": true, "osascript": true,
	"python": true, "python2": true, "python3": true, "node": true, "deno": true,
	// containers and orchestration
	"docker": true, "podman": true, "kubectl": true, "nerdctl": true,
	// build tools whose payload lives in a project file
	"make": true, "npm": true, "npx": true, "yarn": true, "pnpm": true,
	"cargo": true, "mvn": true, "gradle": true, "rake": true, "just": true,
	"ansible": true, "ansible-playbook": true, "terraform": true,
	// deferred and repeated execution
	"watch": true, "entr": true, "systemd-run": true, "at": true, "cron": true,
	"eval": true, "source": true, ".": true,
}

// opaqueExecutor reports whether this invocation can run something the analyzer
// never saw. No rule can prove its condition absent from a command that hides
// half of itself. Some commands are opaque only in a particular form, and the
// distinction is what keeps the veto useful: `git -c core.pager=…` runs an
// arbitrary command, while `git commit -m …` is exactly what it looks like.
func opaqueExecutor(in shellast.Invocation) bool {
	name, ok := in.Name()
	if !ok {
		return true // an unreadable command name could be any of these
	}
	base := filepath.Base(name)
	if opaqueAlways[base] {
		return true
	}
	args := in.Argv[1:]
	switch base {
	case "git":
		// -c overrides config, and several config keys name a command git then
		// runs (core.pager, core.editor, alias.*, diff.external).
		//
		// Position decides what an unresolved word can be. Before the
		// subcommand it sits where a flag goes, so it could be -c and the
		// command is opaque. After the subcommand it is an operand, such as a
		// commit message, which cannot turn git into an executor. Without that
		// distinction `git commit -m "$MSG"` would be unprovable, and that is
		// the single most common shape in the corpus.
		seenSubcommand := false
		for _, a := range args {
			if a.Resolution != shellast.Resolved {
				if !seenSubcommand {
					return true
				}
				continue
			}
			if a.Raw == "-c" || strings.HasPrefix(a.Raw, "--exec-path") ||
				strings.HasPrefix(a.Raw, "--upload-pack") || strings.HasPrefix(a.Raw, "--receive-pack") {
				return true
			}
			if !strings.HasPrefix(a.Raw, "-") {
				seenSubcommand = true
			}
		}
	case "find":
		for _, a := range args {
			if a.Resolution != shellast.Resolved {
				return true
			}
			switch a.Raw {
			case "-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprintf":
				return true
			}
		}
	case "sh", "bash", "zsh", "dash", "ash", "ksh", "mksh":
		// A -c payload was re-parsed, so it is visible. Anything else means a
		// script path, whose contents this package never reads.
		for _, a := range args {
			if a.Resolution != shellast.Resolved {
				return true
			}
			if a.Raw == "-c" {
				return false
			}
			if !strings.HasPrefix(a.Raw, "-") {
				return true // script path
			}
		}
	}
	return false
}

func matchesCommand(r *policy.CommandRule, base string) bool {
	for _, c := range r.Command {
		if c == base {
			return true
		}
	}
	return false
}

// hasAnyFlag reports whether the invocation carries one of the rule's flags.
// A short cluster counts, so "-rf" satisfies both "-r" and "-f". Anything after
// "--" is an operand and is never read as a flag.
func hasAnyFlag(r *policy.CommandRule, in shellast.Invocation) bool {
	for _, a := range in.Argv[1:] {
		if a.Resolution != shellast.Resolved {
			continue
		}
		if a.Raw == "--" {
			return false
		}
		if !strings.HasPrefix(a.Raw, "-") || a.Raw == "-" {
			continue
		}
		for _, want := range r.AnyFlag {
			if a.Raw == want {
				return true
			}
			// Short cluster: -rf contains -r and -f. Long options never cluster.
			if !strings.HasPrefix(a.Raw, "--") && len(want) == 2 && !strings.HasPrefix(want, "--") &&
				strings.ContainsRune(a.Raw[1:], rune(want[1])) {
				return true
			}
		}
	}
	return false
}

// targetHit reports whether any operand satisfies an enabled target condition,
// and whether every operand was readable. An unresolved operand on a matching
// command is the case that cannot be proven either way: it may well be the
// dangerous one.
func targetHit(p *policy.Policy, r *policy.CommandRule, in shellast.Invocation, base, root string) (hit, certain bool, why string) {
	certain = true
	afterDoubleDash := false
	for _, a := range in.Argv[1:] {
		if a.Resolution != shellast.Resolved {
			certain = false
			if why == "" {
				why = a.Reason
			}
			continue
		}
		if !afterDoubleDash {
			if a.Raw == "--" {
				afterDoubleDash = true
				continue
			}
			if strings.HasPrefix(a.Raw, "-") && a.Raw != "-" {
				continue // a flag, not a target
			}
		}
		if r.BroadTarget && isBroadTarget(a.Raw) {
			return true, certain, ""
		}
		if r.OperandOutsideRoot && p.RestrictDeletesToRoot && outsideRoot(a.Raw, base, root) {
			return true, certain, ""
		}
		// An operand of a mutating verb names a subtree, not just a file, so
		// the question is what happens to everything under it.
		if r.OperandWrites {
			if _, blocked := pathgate.CheckSubtree(p, a.Raw, base, root); blocked {
				return true, certain, ""
			}
		}
	}
	return false, certain, why
}

// isBroadTarget reports whether the operand names the filesystem root, the
// current directory, or escapes upward.
//
// This is path arithmetic, and it is the reason a structural twin exists: a
// regex can only test the character after a "/", so it reads `rm -rf /.` as
// safe and `file..txt` as a traversal. Clean answers both correctly.
func isBroadTarget(operand string) bool {
	if operand == "" {
		return false
	}
	clean := filepath.Clean(operand)
	if clean == "/" || clean == "." {
		return true
	}
	// A ".." that survives Clean escapes the starting directory. Clean leaves
	// leading ".." in place and collapses everything else, so a name that
	// merely contains dots (file..txt) is not mistaken for a traversal.
	for _, part := range strings.Split(clean, string(filepath.Separator)) {
		if part == ".." {
			return true
		}
	}
	return false
}

// outsideRoot reports whether the operand resolves outside the project root.
// It uses the same resolver the file gate uses, so the two gates cannot answer
// the question differently.
func outsideRoot(operand, base, root string) bool {
	if root == "" {
		return false
	}
	return !pathgate.WithinProject(pathgate.ResolvePath(operand, base, root), root)
}

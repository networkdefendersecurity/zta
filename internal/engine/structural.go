package engine

import (
	"path/filepath"
	"runtime"
	"strings"

	"github.com/networkdefendersecurity/zta/internal/pathgate"
	"github.com/networkdefendersecurity/zta/internal/policy"
	"github.com/networkdefendersecurity/zta/internal/shellast"
)

// argvUnion matches the text rules against each invocation's joined resolved
// argv, in addition to the raw command text.
//
// This is what keeps an existing user rule working through quoting. The
// README's own example, `terraform[[:space:]]+apply`, matches a command string,
// and splicing a quote between the two words defeats it while the command still
// runs. Joining the parsed argv puts the words back together.
//
// Union only. A match here adds a deny and can never remove one, because
// joining argv back into a string reintroduces exactly the code/data confusion
// this package exists to remove: `git commit -m "terraform apply is scary"`
// joins to text that matches. That is tolerable only because the raw command
// already matches it too, so no new false positive appears.
//
// A rule some structural rule vetoed is skipped, or the two would fight: the
// commit message above joins back into text destructive-delete matches, which
// is the false positive the veto just cleared.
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

// structuralApplies reports whether the parse can be trusted to describe this
// command's language.
//
// The analyzer reads POSIX shell. "posix" is declared by the Bash tool and the
// sandbox shim. "" means the adapter could not tell, which happens for Cursor's
// beforeShellExecution and Copilot's exec branch: those carry whatever shell
// the platform provides. Off Windows there is no PowerShell to confuse a POSIX
// parse with, so "" is POSIX in practice. On Windows the ambiguity is real, and
// a wrong parse could feed the veto, which is the one direction that turns a
// block into an allow. So Windows plus an undeclared shell gets nothing.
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
	// Ask names the rules that guard this command but could not read the
	// position they guard, e.g. `rm -rf "$T"`. The target may well be the
	// dangerous one, and no analysis will ever say. A human decides.
	Ask []*policy.CommandRule
	// AskWhy is why the guarded position was unreadable, e.g. param-expansion.
	// A rise in one reason is an attack signal rather than noise.
	AskWhy string
	// Redirect is a blocking decision from a write redirect, e.g. a shell
	// command writing to a path the file gate would refuse.
	Redirect *policy.Decision
	// ArgvHit is a DenyExec rule that the joined resolved argv matches. It is
	// set only when the raw text did not already match, so it names a rule that
	// quoting had been defeating.
	ArgvHit *policy.Rule
}

// redirectWrite checks every write redirect against the same path rules a
// declared write tool call reaches.
//
// A redirect is a write that never appears in argv, so `echo x > /etc/hosts`
// has always been exec text to this engine and nothing else. Routing it through
// pathgate is what closes that, and using pathgate rather than a second copy of
// the checks is what keeps the shell gate and the file gate from drifting.
//
// Only a resolved target is checked. An unresolved one cannot be canonicalized,
// and guessing a path is how a wrong deny or a wrong allow gets made.
func redirectWrite(p *policy.Policy, e *policy.Event, res *shellast.Result) *policy.Decision {
	if res == nil {
		return nil
	}
	for _, in := range res.Invocations {
		for _, rd := range in.Redirects {
			if !rd.IsWrite() || rd.Target.Resolution != shellast.Resolved || rd.Target.Raw == "" {
				continue
			}
			if d, blocked := pathgate.CheckWrite(p, rd.Target.Raw, e.Cwd, p.ProjectRoot); blocked {
				return &d
			}
		}
	}
	return nil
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
	root := pathgate.ResolveRoot(p.ProjectRoot)
	base := pathgate.ResolveRoot(e.Cwd)
	if base == "" {
		base = root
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
			if why != "" {
				v.Ask = append(v.Ask, r)
				if v.AskWhy == "" {
					v.AskWhy = why
				}
			}
		}
	}
	for name, n := range claimed {
		if cleared[name] == n {
			v.Vetoes[name] = true
		}
	}
	v.Redirect = redirectWrite(p, e, res)
	v.ArgvHit = argvUnion(p, res, v.Vetoes)
	return v
}

// prove decides what the rule established about the command.
//
// ProofClean is an affirmative finding, not an absence of complaint: every
// invocation was readable, and none of them is the thing this rule guards
// against. An unresolved word only blocks the proof when it sits in a position
// this rule cares about. That is what lets `git commit -m "$MSG"` come back
// clean while `rm -rf "$T"` comes back unknown.
// It returns the proof and, when the proof is unknown because the rule's own
// guarded position was unreadable, the reason. That reason is what turns a
// shrug into a question: `rm -rf "$T"` is a delete whose target nobody can
// read, which is a decision for a human, while `npm run build` is merely opaque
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
// never saw. A rule cannot prove its condition absent from a command that hides
// half of itself.
//
// Some commands are only opaque in a particular form. `git commit -m …` is
// readable; `git -c core.pager=…` runs an arbitrary command. Distinguishing
// them is what keeps the veto useful: treating every git invocation as opaque
// would leave the commit-message false positive unfixed.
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

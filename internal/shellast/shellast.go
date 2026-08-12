// Package shellast turns a raw shell command string into the list of commands
// the shell will actually run. It answers "what argv does this produce", not
// "does this text look dangerous".
//
// A regex over raw command text cannot tell code from data. It cannot see into
// `sh -c`, and it matches inside quoted prose. This package parses the command
// instead, so a policy rule can compare a real argv element against a real path.
//
// The package proves nothing about runtime state. A word that depends on a
// variable, a command substitution, or a glob is marked Unresolved. Unresolved
// is the zero value, so a field that is never set stays unsafe. Callers must
// treat Unresolved as "cannot prove", never as "safe".
//
// The package is observational today. It decides nothing. Before extending it,
// read docs/STRUCTURAL-ENGINE.md, which records the remaining work and the
// findings behind the current design. Several of those findings contradict the
// obvious approach, and one of them fails open.
package shellast

import (
	"fmt"
	"strings"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"
)

// Resolution reports how much of a value the analyzer proved.
//
// Unresolved is deliberately the zero value. A zero-valued Arg is therefore an
// empty string that nothing has proven, which is the safe default. If Resolved
// were zero, every forgotten field would claim to be a proven empty string.
type Resolution int

const (
	// Unresolved means the value depends on runtime state, or the analyzer
	// does not understand it. Reason says which.
	Unresolved Resolution = iota
	// Resolved means Raw holds the exact literal string the shell will use.
	Resolved
)

func (r Resolution) String() string {
	if r == Resolved {
		return "resolved"
	}
	return "unresolved"
}

// Arg is one element of an argv, or a redirect target.
type Arg struct {
	Raw        string     // exact literal; meaningful only when Resolution is Resolved
	Resolution Resolution //
	Reason     string     // why it is unresolved, for the operator message
}

// Redirect is one redirection attached to a command. A redirect target is a
// write destination even though it never appears in argv, so `> /etc/hosts`
// has to reach the same path checks an argv element would.
type Redirect struct {
	Op     string
	Target Arg
}

// Invocation is one command the shell will execute.
type Invocation struct {
	Argv      []Arg
	Redirects []Redirect
	Depth     int    // 0 at top level, 1 inside `sh -c`, and so on
	Origin    string // the shape that produced it, for diagnostics
}

// Resolution reports Resolved only when every argv element is Resolved. An
// Invocation with no argv is Unresolved: there is nothing to judge.
func (in Invocation) Resolution() Resolution {
	if len(in.Argv) == 0 {
		return Unresolved
	}
	for _, a := range in.Argv {
		if a.Resolution != Resolved {
			return Unresolved
		}
	}
	return Resolved
}

// Name returns the resolved command name (argv[0]). ok is false when the name
// itself could not be proven, in which case the caller must not assume the
// command is harmless.
func (in Invocation) Name() (string, bool) {
	if len(in.Argv) == 0 || in.Argv[0].Resolution != Resolved {
		return "", false
	}
	return in.Argv[0].Raw, true
}

// Args returns the resolved literal for each argv element, and false if any
// element is unresolved.
func (in Invocation) Args() ([]string, bool) {
	out := make([]string, 0, len(in.Argv))
	for _, a := range in.Argv {
		if a.Resolution != Resolved {
			return nil, false
		}
		out = append(out, a.Raw)
	}
	return out, true
}

func (in Invocation) String() string {
	parts := make([]string, 0, len(in.Argv))
	for _, a := range in.Argv {
		if a.Resolution == Resolved {
			parts = append(parts, a.Raw)
		} else {
			parts = append(parts, "<?"+a.Reason+">")
		}
	}
	return strings.Join(parts, " ")
}

// Result is the outcome of analyzing one command string.
type Result struct {
	Invocations []Invocation
	// Truncated reports that a resource cap stopped the walk. The invocation
	// list is then incomplete, so a caller must not read "no violation found"
	// as "no violation present".
	Truncated   bool
	TruncReason string
}

// Limits caps the work one command string can cause. Every cap fails closed:
// hitting one sets Truncated, which callers must treat as "unknown", not "safe".
type Limits struct {
	MaxInputBytes  int
	MaxDepth       int
	MaxInvocations int
}

// DefaultLimits are sized for a hook on the hot path of every tool call.
func DefaultLimits() Limits {
	return Limits{MaxInputBytes: 128 << 10, MaxDepth: 8, MaxInvocations: 256}
}

// interpreters run a script supplied as a string argument. Their -c payload is
// re-parsed rather than treated as opaque data, which is what makes
// `sh -c 'rm -rf /'` visible at all.
var interpreters = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "dash": true, "ash": true,
	"ksh": true, "mksh": true, "busybox": true,
}

// wrappers run another command given as their trailing arguments. The wrapped
// command is analyzed in their place.
//
// Each entry has its own flag grammar, so unwrapping is conservative: an
// argument that is not a recognized flag ends the flag region, and anything
// unresolved in that region poisons the result rather than guessing.
var wrappers = map[string]bool{
	"sudo": true, "doas": true, "env": true, "nohup": true, "timeout": true,
	"nice": true, "ionice": true, "setsid": true, "stdbuf": true, "chrt": true,
	"eatmydata": true, "proxychains": true,
}

// stdinDriven commands build their argv from stdin, so the dangerous operand is
// not present in the command text at all. `echo / | xargs rm -rf` has no target
// to check. These are poisoned, never unwrapped: unwrapping would produce a
// plausible `rm -rf` with no operand and invite an Allow.
var stdinDriven = map[string]bool{
	"xargs": true, "script": true, "parallel": true,
}

// Parse analyzes one shell command string.
//
// A parse error is returned as an error. The caller must fail closed on it: an
// attacker can append text that the real shell tolerates and the parser rejects,
// so "did not parse" must never mean "did not match a rule".
func Parse(command string) (*Result, error) {
	return ParseWithLimits(command, DefaultLimits())
}

// ParseWithLimits is Parse with explicit resource caps.
func ParseWithLimits(command string, lim Limits) (*Result, error) {
	if lim.MaxInputBytes > 0 && len(command) > lim.MaxInputBytes {
		return nil, fmt.Errorf("command exceeds %d bytes", lim.MaxInputBytes)
	}
	file, err := parseFile(command)
	if err != nil {
		return nil, err
	}
	w := &walker{lim: lim, res: &Result{}, seen: map[*syntax.CallExpr]bool{}}
	w.stmts(file.Stmts, 0, "top")
	w.sweep(file)
	return w.res, nil
}

// parseFile parses with the bash variant, which is the superset the agent tool
// shells in practice use. A stricter variant would reject bash syntax that the
// real shell accepts, and a rejected parse fails closed, so being permissive
// here avoids blocking valid commands.
func parseFile(src string) (*syntax.File, error) {
	p := syntax.NewParser(syntax.Variant(syntax.LangBash), syntax.KeepComments(false))
	return p.Parse(strings.NewReader(src), "")
}

type walker struct {
	lim  Limits
	res  *Result
	seen map[*syntax.CallExpr]bool
}

func (w *walker) truncate(reason string) bool {
	if !w.res.Truncated {
		w.res.Truncated = true
		w.res.TruncReason = reason
	}
	return true
}

func (w *walker) full() bool {
	if w.lim.MaxInvocations > 0 && len(w.res.Invocations) >= w.lim.MaxInvocations {
		return w.truncate("invocation cap reached")
	}
	return false
}

func (w *walker) emit(in Invocation) {
	if w.full() {
		return
	}
	w.res.Invocations = append(w.res.Invocations, in)
}

// poison records a command that exists but cannot be described. Emitting a
// placeholder rather than nothing is the whole point: a dropped command reads
// downstream as "no command here", which is a silent allow.
func (w *walker) poison(depth int, origin, reason string) {
	w.emit(Invocation{
		Argv:   []Arg{{Resolution: Unresolved, Reason: reason}},
		Depth:  depth,
		Origin: origin,
	})
}

func (w *walker) stmts(list []*syntax.Stmt, depth int, origin string) {
	for _, st := range list {
		w.stmt(st, depth, origin)
	}
}

func (w *walker) stmt(st *syntax.Stmt, depth int, origin string) {
	if st == nil || w.full() {
		return
	}
	redirs := w.redirects(st, depth)
	w.command(st.Cmd, depth, origin, redirs)
}

func (w *walker) redirects(st *syntax.Stmt, depth int) []Redirect {
	if len(st.Redirs) == 0 {
		return nil
	}
	out := make([]Redirect, 0, len(st.Redirs))
	for _, r := range st.Redirs {
		if r == nil || r.Word == nil {
			continue
		}
		out = append(out, Redirect{Op: r.Op.String(), Target: renderWord(r.Word)})
	}
	return out
}

// command dispatches on the concrete command node. Every branch either recurses
// or emits. The default branch emits a poisoned invocation instead of returning
// silently, so a node kind added by a future parser version degrades to "cannot
// prove" rather than disappearing.
func (w *walker) command(cmd syntax.Command, depth int, origin string, redirs []Redirect) {
	if cmd == nil {
		return
	}
	if w.lim.MaxDepth > 0 && depth > w.lim.MaxDepth {
		w.truncate("depth cap reached")
		w.poison(depth, origin, "depth-cap")
		return
	}

	switch c := cmd.(type) {
	case *syntax.CallExpr:
		w.call(c, depth, origin, redirs)

	case *syntax.BinaryCmd:
		// covers &&, ||, and |
		w.stmt(c.X, depth, origin)
		w.stmt(c.Y, depth, origin)

	case *syntax.Subshell:
		w.stmts(c.Stmts, depth, "subshell")

	case *syntax.Block:
		w.stmts(c.Stmts, depth, origin)

	case *syntax.IfClause:
		w.stmts(c.Cond, depth, "if-cond")
		w.stmts(c.Then, depth, "if-then")
		if c.Else != nil {
			w.command(c.Else, depth, "if-else", nil)
		}

	case *syntax.WhileClause:
		w.stmts(c.Cond, depth, "while-cond")
		w.stmts(c.Do, depth, "while-body")

	case *syntax.ForClause:
		w.stmts(c.Do, depth, "for-body")

	case *syntax.CaseClause:
		for _, item := range c.Items {
			w.stmts(item.Stmts, depth, "case-item")
		}

	case *syntax.FuncDecl:
		// The body is recorded where it is declared. A later call to the
		// function is a separate CallExpr that this package does not link to
		// the body, so the body is analyzed here rather than skipped.
		w.stmt(c.Body, depth, "func-body")

	case *syntax.ArithmCmd, *syntax.TestClause, *syntax.DeclClause, *syntax.LetClause:
		// These do not run an external command on their own.

	case *syntax.TimeClause:
		w.stmt(c.Stmt, depth, origin)

	case *syntax.CoprocClause:
		w.stmt(c.Stmt, depth, "coproc")

	default:
		w.poison(depth, origin, fmt.Sprintf("unhandled-node:%T", cmd))
	}
}

func (w *walker) call(c *syntax.CallExpr, depth int, origin string, redirs []Redirect) {
	w.seen[c] = true

	// A bare assignment (FOO=bar) with no command runs nothing.
	if len(c.Args) == 0 {
		return
	}

	argv := make([]Arg, 0, len(c.Args))
	for _, word := range c.Args {
		argv = append(argv, renderWord(word))
	}

	// Command substitutions inside the arguments execute in their own right,
	// so they are walked even though they also poison the enclosing word.
	for _, word := range c.Args {
		w.nestedFromWord(word, depth)
	}

	in := Invocation{Argv: argv, Redirects: redirs, Depth: depth, Origin: origin}

	name, ok := in.Name()
	if !ok {
		w.emit(in)
		return
	}
	base := basename(name)

	// A command that reads its operands from stdin has no operand here to
	// judge, and unwrapping it would manufacture a harmless-looking argv.
	if stdinDriven[base] {
		w.emit(in)
		w.poison(depth, base+"-stdin", "operands-from-stdin:"+base)
		return
	}

	w.emit(in)

	if interpreters[base] {
		w.interpreterPayload(in, depth)
		return
	}
	if wrappers[base] {
		w.unwrap(in, depth, base)
	}
}

// interpreterPayload re-parses the script argument of `sh -c <script>`.
func (w *walker) interpreterPayload(in Invocation, depth int) {
	for i := 1; i < len(in.Argv); i++ {
		a := in.Argv[i]
		if a.Resolution != Resolved {
			// The flag region is unreadable, so whether a payload follows
			// cannot be determined.
			w.poison(depth+1, "interpreter-c", "unresolved-interpreter-arg")
			return
		}
		if a.Raw == "-c" {
			if i+1 >= len(in.Argv) {
				return
			}
			payload := in.Argv[i+1]
			if payload.Resolution != Resolved {
				w.poison(depth+1, "interpreter-c", "unresolved-script")
				return
			}
			w.nested(payload.Raw, depth+1, "interpreter-c")
			return
		}
		if !strings.HasPrefix(a.Raw, "-") {
			// First non-flag argument is a script path, not inline code.
			return
		}
	}
}

// unwrap analyzes the command a wrapper runs. Flag grammars differ per wrapper,
// so anything unrecognized ends the scan conservatively.
func (w *walker) unwrap(in Invocation, depth int, wrapper string) {
	i := 1
	seenOperand := false
	for ; i < len(in.Argv); i++ {
		a := in.Argv[i]
		if a.Resolution != Resolved {
			w.poison(depth+1, wrapper+"-wrapped", "unresolved-wrapper-arg")
			return
		}
		tok := a.Raw
		// `env` takes VAR=value pairs before the command.
		if wrapper == "env" && strings.Contains(tok, "=") && !strings.HasPrefix(tok, "-") {
			continue
		}
		if strings.HasPrefix(tok, "-") {
			// Flags that take a separate value. Skipping only these keeps the
			// scan from swallowing the wrapped command name.
			if takesValue(wrapper, tok) && i+1 < len(in.Argv) {
				i++
			}
			continue
		}
		// Some wrappers take a positional operand of their own before the
		// command. `timeout 5 rm -rf /` is the common one: 5 is a duration, not
		// the command being wrapped.
		if operands := leadingOperands(wrapper); operands > 0 && !seenOperand {
			seenOperand = true
			continue
		}
		break
	}
	if i >= len(in.Argv) {
		return
	}
	inner := Invocation{
		Argv:   in.Argv[i:],
		Depth:  depth + 1,
		Origin: wrapper + "-wrapped",
	}
	w.emit(inner)

	// The wrapped command may itself be an interpreter or another wrapper.
	if name, ok := inner.Name(); ok {
		base := basename(name)
		if stdinDriven[base] {
			w.poison(depth+1, base+"-stdin", "operands-from-stdin:"+base)
			return
		}
		if interpreters[base] {
			w.interpreterPayload(inner, depth+1)
		} else if wrappers[base] {
			w.unwrap(inner, depth+1, base)
		}
	}
}

// leadingOperands reports how many positional arguments a wrapper consumes for
// itself before the command it runs.
func leadingOperands(wrapper string) int {
	if wrapper == "timeout" {
		return 1 // DURATION
	}
	return 0
}

// takesValue reports whether a wrapper flag consumes the next argument.
func takesValue(wrapper, flag string) bool {
	if strings.Contains(flag, "=") {
		return false
	}
	switch wrapper {
	case "timeout":
		return flag == "-s" || flag == "--signal" || flag == "-k" || flag == "--kill-after"
	case "nice":
		return flag == "-n" || flag == "--adjustment"
	case "ionice":
		return flag == "-c" || flag == "-n" || flag == "-p"
	case "chrt":
		return flag == "-p"
	case "stdbuf":
		return flag == "-i" || flag == "-o" || flag == "-e"
	case "sudo":
		return flag == "-u" || flag == "--user" || flag == "-g" || flag == "--group" || flag == "-p"
	case "env":
		return flag == "-u" || flag == "--unset" || flag == "-S"
	}
	return false
}

// nested parses a script string discovered inside another command.
func (w *walker) nested(src string, depth int, origin string) {
	if w.lim.MaxDepth > 0 && depth > w.lim.MaxDepth {
		w.truncate("depth cap reached")
		w.poison(depth, origin, "depth-cap")
		return
	}
	file, err := parseFile(src)
	if err != nil {
		// An unparsable payload is a command that exists and cannot be read.
		w.poison(depth, origin, "nested-parse-error")
		return
	}
	sub := &walker{lim: w.lim, res: w.res, seen: w.seen}
	sub.stmts(file.Stmts, depth, origin)
	sub.sweep(file)
}

// nestedFromWord walks command substitutions that appear inside a word. They
// execute, so they are real invocations, independent of the fact that they also
// make the enclosing word unresolved.
func (w *walker) nestedFromWord(word *syntax.Word, depth int) {
	if word == nil {
		return
	}
	syntax.Walk(word, func(n syntax.Node) bool {
		switch t := n.(type) {
		case *syntax.CmdSubst:
			w.stmts(t.Stmts, depth+1, "cmd-subst")
			return false
		case *syntax.ProcSubst:
			w.stmts(t.Stmts, depth+1, "proc-subst")
			return false
		}
		return true
	})
}

// sweep enforces the invariant that no command is silently dropped.
//
// The dispatch in command() is a closed type switch, and a closed type switch
// over a third-party AST is a standing bug risk: a node kind it does not name
// contributes nothing, and "no invocation" reads downstream as "nothing to
// check". sweep walks the same tree generically and emits a poisoned entry for
// every CallExpr the structured pass never visited, so a gap degrades to
// "cannot prove" instead of vanishing.
func (w *walker) sweep(file *syntax.File) {
	syntax.Walk(file, func(n syntax.Node) bool {
		c, ok := n.(*syntax.CallExpr)
		if !ok || w.seen[c] || len(c.Args) == 0 {
			return true
		}
		w.seen[c] = true
		argv := make([]Arg, 0, len(c.Args))
		for _, word := range c.Args {
			argv = append(argv, renderWord(word))
		}
		w.emit(Invocation{Argv: argv, Depth: 0, Origin: "unvisited"})
		return true
	})
}

func basename(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
}

// sentinelEnv is a runtime assertion behind the structural scan.
//
// The expand.Environ interface cannot report an error, so an unset variable
// expands to an empty string that is indistinguishable from a literal. That is
// the fail-open this package exists to avoid, and it cannot be prevented by
// configuring the expander. Instead the structural scan removes every
// expansion first, and this env catches the case where it missed one.
//
// IFS and PWD are exempt: the expander consults both unconditionally as part of
// field splitting, whatever the word contains, so they carry no information
// about the word itself. A lookup of any other name means a parameter
// expansion reached pass 2, which is a bug, and the word is discarded.
type sentinelEnv struct{ leaked *string }

func (e sentinelEnv) Get(name string) expand.Variable {
	if name != "IFS" && name != "PWD" && *e.leaked == "" {
		*e.leaked = name
	}
	return expand.Variable{}
}

func (e sentinelEnv) Each(func(string, expand.Variable) bool) {}

// renderWord converts one parsed word into an Arg.
//
// It runs two passes, and the order matters. The structural pass decides
// whether the word is knowable; the library pass only converts a knowable word
// into its exact bytes.
//
// Doing it the other way round, by calling the expander and trusting its
// output, fails open: expand renders "$HOME" against an empty environment as
// the empty string and reports no error, which turns "cannot prove this path"
// into "this path is empty and harmless".
func renderWord(word *syntax.Word) Arg {
	if word == nil {
		return Arg{Reason: "nil-word"}
	}
	// Pass 1: structural. Anything that depends on runtime state poisons.
	if reason := scanParts(word.Parts); reason != "" {
		return Arg{Reason: reason}
	}
	// Pass 2: lexical only. Unescaping and ANSI-C decoding are exactly the
	// work that must not be hand-rolled, since shell quoting is what produced
	// the defects this package replaces.
	leaked := ""
	cfg := &expand.Config{Env: sentinelEnv{leaked: &leaked}}
	fields, err := expand.Fields(cfg, word)
	if err != nil {
		return Arg{Reason: "expand-error"}
	}
	if leaked != "" {
		return Arg{Reason: "env-lookup:" + leaked}
	}
	if len(fields) != 1 {
		// A word that is not exactly one field after expansion is not a single
		// operand this package can describe.
		return Arg{Reason: fmt.Sprintf("field-count:%d", len(fields))}
	}
	return Arg{Raw: fields[0], Resolution: Resolved}
}

// scanParts reports the first reason a word cannot be resolved, or "".
func scanParts(parts []syntax.WordPart) string {
	for i, p := range parts {
		switch t := p.(type) {
		case *syntax.Lit:
			if reason := globReason(t.Value); reason != "" {
				return reason
			}
			// A leading ~ expands to the invoking user's home directory. That
			// is runtime state this package deliberately does not read, so the
			// word is left for the resolver, which knows the real home. Note
			// the tilde only expands unquoted and at the start of a word.
			if i == 0 && strings.HasPrefix(t.Value, "~") {
				return "tilde-expansion"
			}
		case *syntax.SglQuoted:
			// Both plain '...' and ANSI-C $'...' are literal. Value is the raw
			// source text in each case, so the expander decodes it in pass 2.
		case *syntax.DblQuoted:
			if reason := scanParts(t.Parts); reason != "" {
				return reason
			}
		case *syntax.ParamExp:
			return "param-expansion"
		case *syntax.CmdSubst:
			return "command-substitution"
		case *syntax.ArithmExp:
			return "arithmetic-expansion"
		case *syntax.ProcSubst:
			return "process-substitution"
		case *syntax.ExtGlob:
			return "extended-glob"
		default:
			return fmt.Sprintf("unknown-part:%T", p)
		}
	}
	return ""
}

// globReason poisons unquoted glob metacharacters. A glob expands against
// directory contents at run time, and reading the directory here would both
// race the shell and change the answer depending on what happens to exist.
// `rm -rf ./build/*` is therefore unprovable rather than safe.
func globReason(lit string) string {
	if strings.ContainsAny(lit, "*?") {
		return "glob"
	}
	if strings.Contains(lit, "[") && strings.Contains(lit, "]") {
		return "glob"
	}
	return ""
}

// Describe renders a Result for the audit log.
func Describe(r *Result) string {
	if r == nil {
		return ""
	}
	var b strings.Builder
	for i, in := range r.Invocations {
		if i > 0 {
			b.WriteString(" ; ")
		}
		fmt.Fprintf(&b, "[%s]%s", in.Origin, in.String())
	}
	if r.Truncated {
		fmt.Fprintf(&b, " (truncated: %s)", r.TruncReason)
	}
	return b.String()
}

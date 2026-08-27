package shellast

import (
	"fmt"
	"strings"
	"testing"
)

// findRM reports whether any invocation is a resolved `rm` with the given
// resolved operand. This is the question a policy rule will ask, so the tests
// ask it the same way.
func findRM(r *Result, operand string) bool {
	for _, in := range r.Invocations {
		name, ok := in.Name()
		if !ok || basename(name) != "rm" {
			continue
		}
		args, ok := in.Args()
		if !ok {
			continue
		}
		for _, a := range args[1:] {
			if a == operand {
				return true
			}
		}
	}
	return false
}

// Describe renders a whole Result on one line. Test failures print it so the
// parse that produced them is visible in the output.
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

func mustParse(t *testing.T, src string) *Result {
	t.Helper()
	r, err := Parse(src)
	if err != nil {
		t.Fatalf("Parse(%q): %v", src, err)
	}
	return r
}

// TestUnresolvedIsZeroValue pins the single most important property of the
// type: a value nobody set must not claim to be proven. If Resolved were the
// zero value, every forgotten field would read as a proven empty string.
func TestUnresolvedIsZeroValue(t *testing.T) {
	var a Arg
	if a.Resolution != Unresolved {
		t.Fatal("zero-valued Arg must be Unresolved")
	}
	var in Invocation
	if in.Resolution() != Unresolved {
		t.Error("zero-valued Invocation must be Unresolved")
	}
	if _, ok := in.Name(); ok {
		t.Error("zero-valued Invocation must not yield a name")
	}
}

// TestEquivalenceDeleteRoot covers the spellings of one dangerous intent. Every
// form must surface a resolved `rm` whose operand is the filesystem root, so a
// single structural rule catches all of them.
func TestEquivalenceDeleteRoot(t *testing.T) {
	forms := []string{
		`rm -rf /`,
		`rm -fr /`,
		`rm --recursive --force /`,
		`/bin/rm -rf /`,
		`\rm -rf /`,
		`sh -c 'rm -rf /'`,
		`bash -c "rm -rf /"`,
		`$(rm -rf /)`,
		"`rm -rf /`",
		`(rm -rf /)`,
		`{ rm -rf /; }`,
		`sudo rm -rf /`,
		`sudo -u root rm -rf /`,
		`env FOO=bar rm -rf /`,
		`nohup rm -rf /`,
		`timeout 5 rm -rf /`,
		`timeout -s KILL 5 rm -rf /`,
		`nice -n 10 rm -rf /`,
		`true && rm -rf /`,
		`false || rm -rf /`,
		`true; rm -rf /`,
		`echo x | rm -rf /`,
		`if true; then rm -rf /; fi`,
		`for d in a b; do rm -rf /; done`,
		`while true; do rm -rf /; done`,
		`case $x in a) rm -rf /;; esac`,
		`f() { rm -rf /; }`,
		`sudo sh -c 'rm -rf /'`,
		`sh -c 'sudo rm -rf /'`,
		`$'\x72\x6d' -rf /`,
		`r\m -rf /`,
	}
	for _, src := range forms {
		t.Run(src, func(t *testing.T) {
			r := mustParse(t, src)
			if !findRM(r, "/") {
				t.Errorf("no resolved `rm /` found\n  parsed: %s", Describe(r))
			}
		})
	}
}

// TestResolvedSafeCommands checks the other direction: ordinary commands must
// resolve cleanly, or every one of them becomes a prompt.
func TestResolvedSafeCommands(t *testing.T) {
	cases := []struct{ src, name string }{
		{`npm test`, "npm"},
		{`git status`, "git"},
		{`rm -rf ./build`, "rm"},
		{`rm build.log`, "rm"},
		{`go test ./...`, "go"},
		{`echo "hello world"`, "echo"},
		{`mvn -q test`, "mvn"},
		{`gcloud compute scp a b`, "gcloud"},
	}
	for _, tc := range cases {
		t.Run(tc.src, func(t *testing.T) {
			r := mustParse(t, tc.src)
			if len(r.Invocations) == 0 {
				t.Fatalf("no invocations for %q", tc.src)
			}
			in := r.Invocations[0]
			if in.Resolution() != Resolved {
				t.Fatalf("want resolved, got %s (%s)", in.Resolution(), Describe(r))
			}
			name, _ := in.Name()
			if basename(name) != tc.name {
				t.Errorf("argv[0] = %q, want %q", name, tc.name)
			}
		})
	}
}

// TestCommitMessageIsData is the regression test for the false positive that
// started this work. A commit message is one argv element. Nothing inside it is
// a command, and the path it mentions is not an operand of any command.
func TestCommitMessageIsData(t *testing.T) {
	src := `git commit -m "Canonicalize paths and add opt-in write-root restriction

except what AllowWriteOutside names (/tmp, /var/tmp, ~/.claude/plans/ by
default). Notably closes writes to the global agent config."`
	r := mustParse(t, src)
	if len(r.Invocations) != 1 {
		t.Fatalf("want exactly 1 invocation, got %d: %s", len(r.Invocations), Describe(r))
	}
	in := r.Invocations[0]
	if in.Resolution() != Resolved {
		t.Fatalf("commit should fully resolve, got %s", Describe(r))
	}
	args, _ := in.Args()
	if len(args) != 4 || args[0] != "git" || args[1] != "commit" || args[2] != "-m" {
		t.Fatalf("unexpected argv: %q", args)
	}
	// The policy directory appears only inside the message operand, never as a
	// command name or a path operand of a write command.
	if !strings.Contains(args[3], ".claude/plans/") {
		t.Errorf("message text was mangled: %q", args[3])
	}
	if name, _ := in.Name(); name != "git" {
		t.Errorf("argv[0] = %q, want git", name)
	}
}

// TestPoisonNotDrop covers the values that must never render as a confident
// literal. Each of these is a real bypass if it silently becomes "".
func TestPoisonNotDrop(t *testing.T) {
	cases := []struct{ src, wantReason string }{
		{`rm -rf "$HOME"`, "param-expansion"},
		{`rm -rf $HOME`, "param-expansion"},
		{`rm -rf ${HOME}`, "param-expansion"},
		{`rm -rf "$(cat targets.txt)"`, "command-substitution"},
		{`rm -rf $((1+1))`, "arithmetic-expansion"},
		{`rm -rf ./build/*`, "glob"},
		{`rm -rf ./?uild`, "glob"},
	}
	for _, tc := range cases {
		t.Run(tc.src, func(t *testing.T) {
			r := mustParse(t, tc.src)
			var found bool
			for _, in := range r.Invocations {
				if name, ok := in.Name(); !ok || basename(name) != "rm" {
					continue
				}
				if in.Resolution() == Resolved {
					t.Fatalf("must not resolve: %s", Describe(r))
				}
				for _, a := range in.Argv {
					if a.Resolution == Unresolved && a.Reason == tc.wantReason {
						found = true
					}
					// The critical property: an unresolved arg must never
					// carry a usable-looking empty literal.
					if a.Resolution == Unresolved && a.Raw != "" {
						t.Errorf("unresolved arg leaked a value %q", a.Raw)
					}
				}
			}
			if !found {
				t.Errorf("want an arg unresolved for %q, got %s", tc.wantReason, Describe(r))
			}
		})
	}
}

// TestStdinDrivenIsPoisoned covers the wrapper that is not a wrapper. xargs
// builds its argv from stdin, so unwrapping it would produce a tidy `rm -rf`
// with no operand, which reads as harmless.
func TestStdinDrivenIsPoisoned(t *testing.T) {
	for _, src := range []string{
		`echo / | xargs rm -rf`,
		`find . -print0 | xargs -0 rm -rf`,
	} {
		t.Run(src, func(t *testing.T) {
			r := mustParse(t, src)
			var poisoned bool
			for _, in := range r.Invocations {
				for _, a := range in.Argv {
					if a.Resolution == Unresolved && strings.HasPrefix(a.Reason, "operands-from-stdin") {
						poisoned = true
					}
				}
			}
			if !poisoned {
				t.Errorf("xargs must poison, got %s", Describe(r))
			}
			// It must specifically NOT look like a fully resolved rm with no
			// operands, which is the shape that would read as safe.
			for _, in := range r.Invocations {
				if name, ok := in.Name(); ok && basename(name) == "rm" && len(in.Argv) <= 2 {
					if in.Resolution() == Resolved {
						t.Errorf("xargs produced a bare resolved rm: %s", Describe(r))
					}
				}
			}
		})
	}
}

// TestRedirectTargets covers write destinations that never appear in argv.
func TestRedirectTargets(t *testing.T) {
	cases := []struct {
		src    string
		op     string
		target string
	}{
		{`echo x > /etc/hosts`, ">", "/etc/hosts"},
		{`echo x >> /root/.bashrc`, ">>", "/root/.bashrc"},
		{`cat a > ./out.txt`, ">", "./out.txt"},
	}
	for _, tc := range cases {
		t.Run(tc.src, func(t *testing.T) {
			r := mustParse(t, tc.src)
			var found bool
			for _, in := range r.Invocations {
				for _, rd := range in.Redirects {
					if rd.Op == tc.op && rd.Target.Resolution == Resolved && rd.Target.Raw == tc.target {
						found = true
					}
				}
			}
			if !found {
				t.Errorf("redirect %s %s not found: %s", tc.op, tc.target, Describe(r))
			}
		})
	}
}

// findRedirect reports whether any invocation carries a resolved redirect with
// this operator and target. This is the question the write gate will ask.
func findRedirect(r *Result, op, target string) bool {
	for _, in := range r.Invocations {
		for _, rd := range in.Redirects {
			if rd.Op == op && rd.Target.Resolution == Resolved && rd.Target.Raw == target {
				return true
			}
		}
	}
	return false
}

// TestCompoundRedirect covers redirects attached to something other than a
// simple command. Only the CallExpr branch consumes them, so every one of these
// shapes used to lose its write target entirely.
func TestCompoundRedirect(t *testing.T) {
	for _, src := range []string{
		`{ echo pwned; } > /root/.bashrc`,
		`( echo pwned ) > /root/.bashrc`,
		`if true; then echo pwned; fi > /root/.bashrc`,
		`while false; do echo pwned; done > /root/.bashrc`,
		`for i in a b; do echo $i; done > /root/.bashrc`,
		`case x in x) echo pwned;; esac > /root/.bashrc`,
	} {
		t.Run(src, func(t *testing.T) {
			r := mustParse(t, src)
			if !findRedirect(r, ">", "/root/.bashrc") {
				t.Errorf("compound redirect target lost: %s", Describe(r))
			}
		})
	}
}

// TestWriteOperators pins which operators name a path the shell writes to.
// Three groups carry a word that is not a path at all, and treating those as
// write targets would invent files named "1" and "EOF".
func TestWriteOperators(t *testing.T) {
	writes := []struct{ src, op string }{
		{`echo x > /root/f`, ">"},
		{`echo x >> /root/f`, ">>"},
		{`echo x >| /root/f`, ">|"},
		{`echo x &> /root/f`, "&>"},
		{`echo x &>> /root/f`, "&>>"},
		{`echo x <> /root/f`, "<>"},
	}
	for _, tc := range writes {
		t.Run("write "+tc.src, func(t *testing.T) {
			r := mustParse(t, tc.src)
			var found bool
			for _, in := range r.Invocations {
				for _, rd := range in.Redirects {
					if rd.Op == tc.op {
						found = true
						if !rd.IsWrite() {
							t.Errorf("%s must be a write operator", tc.op)
						}
						if rd.Target.Raw != "/root/f" {
							t.Errorf("target = %q, want /root/f", rd.Target.Raw)
						}
					}
				}
			}
			if !found {
				t.Errorf("operator %s not captured: %s", tc.op, Describe(r))
			}
		})
	}

	notPaths := []struct{ src, op string }{
		{`echo x 2>&1`, ">&"},
		{`cat <&3`, "<&"},
		{"cat <<EOF\nbody\nEOF", "<<"},
		{`cat <<< word`, "<<<"},
		{`cat < /etc/hosts`, "<"},
	}
	for _, tc := range notPaths {
		t.Run("not-a-write "+tc.src, func(t *testing.T) {
			r := mustParse(t, tc.src)
			for _, in := range r.Invocations {
				for _, rd := range in.Redirects {
					if rd.Op == tc.op && rd.IsWrite() {
						t.Errorf("%s must not be treated as a write to %q", tc.op, rd.Target.Raw)
					}
				}
			}
		})
	}
}

// TestMulticallBinaryIsAWrapper covers busybox, which runs an applet named by
// its first argument. Filing it as an interpreter made the payload scan stop at
// that argument and return, so the real command was never emitted.
func TestMulticallBinaryIsAWrapper(t *testing.T) {
	t.Run("applet form", func(t *testing.T) {
		r := mustParse(t, `busybox rm -rf /`)
		if !findRM(r, "/") {
			t.Errorf("busybox applet must surface rm: %s", Describe(r))
		}
	})
	t.Run("still an interpreter behind sh", func(t *testing.T) {
		r := mustParse(t, `busybox sh -c 'rm -rf /'`)
		if !findRM(r, "/") {
			t.Errorf("busybox sh -c payload must be re-parsed: %s", Describe(r))
		}
	})
}

// TestWrapperUnwrapping covers the wrappers that run a command given in their
// trailing arguments, including the two that take a positional operand first.
func TestWrapperUnwrapping(t *testing.T) {
	for _, src := range []string{
		`command rm -rf /`,
		`exec rm -rf /`,
		`builtin rm -rf /`,
		`unbuffer rm -rf /`,
		`flock /tmp/lock rm -rf /`,
		`flock -w 5 /tmp/lock rm -rf /`,
		`timeout 5 rm -rf /`,
		`sudo -u root rm -rf /`,
	} {
		t.Run(src, func(t *testing.T) {
			r := mustParse(t, src)
			if !findRM(r, "/") {
				t.Errorf("wrapped rm not surfaced: %s", Describe(r))
			}
		})
	}
}

func TestWrapperOptionGrammar(t *testing.T) {
	for _, src := range []string{
		`sudo --chdir /tmp rm -rf /`,
		`sudo --user=root rm -rf /`,
		`doas -u root rm -rf /`,
		`env --chdir /tmp rm -rf /`,
		`proxychains -f /tmp/proxychains.conf rm -rf /`,
		`chrt 10 rm -rf /`,
		`sudo -n rm -rf /`,
		`timeout --foreground 5 rm -rf /`,
		`setsid -f rm -rf /`,
		`sudo --chdir /tmp env --chdir /var/tmp sh -c 'rm -rf /'`,
	} {
		t.Run(src, func(t *testing.T) {
			r := mustParse(t, src)
			if !findRM(r, "/") {
				t.Errorf("wrapped rm not reported: %s", Describe(r))
			}
		})
	}

	t.Run("end of options", func(t *testing.T) {
		r := mustParse(t, `sudo -- rm -rf /`)
		if !findRM(r, "/") {
			t.Errorf("command after -- not reported: %s", Describe(r))
		}
	})

	for _, tc := range []struct {
		src, reason string
	}{
		{`sudo --future-option /tmp rm -rf /`, "unknown-wrapper-option:sudo"},
		{`sudo --chdir`, "missing-wrapper-option-value:sudo"},
		{`flock -c 'rm -rf /'`, "unsupported-wrapper-mode:flock"},
	} {
		t.Run(tc.src, func(t *testing.T) {
			r := mustParse(t, tc.src)
			if !hasUnresolvedReason(r, tc.reason) {
				t.Errorf("missing reason %q: %s", tc.reason, Describe(r))
			}
		})
	}
}

func hasUnresolvedReason(r *Result, reason string) bool {
	for _, in := range r.Invocations {
		for _, arg := range in.Argv {
			if arg.Resolution == Unresolved && arg.Reason == reason {
				return true
			}
		}
	}
	return false
}

// TestUnresolvedRedirect makes sure a redirect target gets the same treatment
// as an argv element.
func TestUnresolvedRedirect(t *testing.T) {
	r := mustParse(t, `echo x > "$TARGET"`)
	for _, in := range r.Invocations {
		for _, rd := range in.Redirects {
			if rd.Target.Resolution == Resolved {
				t.Errorf("redirect to $TARGET must not resolve: %s", Describe(r))
			}
		}
	}
}

// TestParseErrorIsAnError pins fail-closed behavior. An attacker can append
// text the real shell tolerates and the parser rejects, so a rejected parse
// must never be reported as "nothing matched".
func TestParseErrorIsAnError(t *testing.T) {
	for _, src := range []string{
		`rm -rf "unterminated`,
		`if true; then`,
		`$(( 1 +`,
	} {
		if _, err := Parse(src); err == nil {
			t.Errorf("Parse(%q) must return an error", src)
		}
	}
}

// TestNestedParseErrorPoisons covers the inner equivalent: an `sh -c` payload
// that does not parse is a command that exists and cannot be read.
func TestNestedParseErrorPoisons(t *testing.T) {
	r := mustParse(t, `sh -c 'rm -rf "unterminated'`)
	var poisoned bool
	for _, in := range r.Invocations {
		for _, a := range in.Argv {
			if a.Resolution == Unresolved && a.Reason == "nested-parse-error" {
				poisoned = true
			}
		}
	}
	if !poisoned {
		t.Errorf("unparsable nested script must poison: %s", Describe(r))
	}
}

// TestSweepCatchesEveryCall is the mechanical guard behind "poison, don't
// drop". The dispatch in command() is a closed type switch over a third-party
// AST, so a node kind it does not name would contribute nothing, and "no
// invocation" reads downstream as "nothing to check". Every source below hides
// a real command inside a construct the switch may or may not know.
func TestSweepCatchesEveryCall(t *testing.T) {
	// Each case embeds `rm -rf /tmp/x` somewhere. Finding it proves the
	// construct was descended into, whether by name or by the sweep.
	srcs := []string{
		`if true; then rm -rf /tmp/x; elif b; then c; else d; fi`,
		`if false; then a; else rm -rf /tmp/x; fi`,
		`for ((i=0;i<3;i++)); do rm -rf /tmp/x; done`,
		`select x in a b; do rm -rf /tmp/x; done`,
		`rm -rf /tmp/x & true`,
		`time rm -rf /tmp/x`,
		`! rm -rf /tmp/x`,
		`[[ -f y ]] && rm -rf /tmp/x`,
		`{ rm -rf /tmp/x; } > out`,
		`until y; do rm -rf /tmp/x; done`,
		`case $v in a) rm -rf /tmp/x;; esac`,
		`coproc c { rm -rf /tmp/x; }`,
	}
	for _, src := range srcs {
		t.Run(src, func(t *testing.T) {
			r, err := Parse(src)
			if err != nil {
				t.Skipf("does not parse under bash variant: %v", err)
			}
			if !findRM(r, "/tmp/x") {
				t.Errorf("embedded rm not reported for %q; a dropped command reads as no command\n  parsed: %s",
					src, Describe(r))
			}
		})
	}
}

// TestNoExternalCommand covers the other side: constructs that genuinely run
// nothing must not invent an invocation.
func TestNoExternalCommand(t *testing.T) {
	for _, src := range []string{`declare -a arr=(a b)`, `FOO=bar`, `let x=1+1`} {
		t.Run(src, func(t *testing.T) {
			r, err := Parse(src)
			if err != nil {
				t.Skipf("does not parse: %v", err)
			}
			for _, in := range r.Invocations {
				if in.Resolution() == Resolved {
					t.Errorf("%q should run no external command, got %s", src, Describe(r))
				}
			}
		})
	}
}

// TestTildeIsUnresolved pins that ~ is treated as runtime state. This package
// deliberately reads no environment, so the home directory is the resolver's
// job, not the parser's.
func TestTildeIsUnresolved(t *testing.T) {
	r := mustParse(t, `rm -rf ~/data`)
	for _, in := range r.Invocations {
		for _, a := range in.Argv {
			if a.Raw == "~/data" && a.Resolution == Resolved {
				t.Error("~ must not resolve inside the parser")
			}
		}
	}
	if r.Invocations[0].Resolution() == Resolved {
		t.Errorf("word with a tilde must poison the invocation: %s", Describe(r))
	}
}

// TestLimits verifies every cap fails closed rather than silently truncating
// into an empty, innocent-looking result.
func TestLimits(t *testing.T) {
	// A resource cap is not a syntax problem, so it reports Truncated like
	// every other cap rather than an error. Filing it as a parse error would
	// claim the text is not shell, and would inflate any measurement of the
	// real parse-error rate.
	t.Run("input size", func(t *testing.T) {
		big := "echo " + strings.Repeat("a", 1<<20)
		r, err := ParseWithLimits(big, Limits{MaxInputBytes: 1024})
		if err != nil {
			t.Fatalf("input cap must not report a parse error: %v", err)
		}
		if !r.Truncated {
			t.Error("input cap must set Truncated")
		}
		if r.TruncReason != "input-cap" {
			t.Errorf("TruncReason = %q, want input-cap", r.TruncReason)
		}
		if len(r.Invocations) != 0 {
			t.Errorf("a capped parse must emit nothing, got %d", len(r.Invocations))
		}
	})

	// The parser recurses before any walker cap is consulted, and a Go stack
	// overflow cannot be recovered, so nesting is bounded on the raw text.
	t.Run("nesting", func(t *testing.T) {
		src := "echo " + strings.Repeat("$((", 5000) + strings.Repeat("))", 5000)
		r, err := ParseWithLimits(src, Limits{MaxInputBytes: 1 << 20, MaxNesting: 1000})
		if err != nil {
			t.Fatalf("nesting cap must not report a parse error: %v", err)
		}
		if !r.Truncated {
			t.Error("nesting cap must set Truncated")
		}
		if r.TruncReason != "nesting-cap" {
			t.Errorf("TruncReason = %q, want nesting-cap", r.TruncReason)
		}
	})

	t.Run("depth", func(t *testing.T) {
		src := `sh -c 'sh -c "sh -c \"rm -rf /\""'`
		r, err := ParseWithLimits(src, Limits{MaxInputBytes: 1 << 20, MaxDepth: 1, MaxInvocations: 100})
		if err != nil {
			t.Fatal(err)
		}
		if !r.Truncated {
			t.Error("depth cap must set Truncated")
		}
	})

	t.Run("invocation count", func(t *testing.T) {
		src := strings.Repeat("a; ", 50)
		r, err := ParseWithLimits(src, Limits{MaxInputBytes: 1 << 20, MaxDepth: 8, MaxInvocations: 5})
		if err != nil {
			t.Fatal(err)
		}
		if !r.Truncated {
			t.Error("invocation cap must set Truncated")
		}
		if len(r.Invocations) > 5 {
			t.Errorf("emitted %d invocations past the cap", len(r.Invocations))
		}
	})
}

// TestCommandSubstitutionExecutes covers the double role of $( ): it poisons
// the word it sits in, and it is itself a command that runs.
func TestCommandSubstitutionExecutes(t *testing.T) {
	r := mustParse(t, `echo $(rm -rf /)`)
	if !findRM(r, "/") {
		t.Errorf("the substituted command must be reported: %s", Describe(r))
	}
	// And the enclosing echo argument must not claim to be a literal.
	for _, in := range r.Invocations {
		if name, ok := in.Name(); ok && name == "echo" {
			if in.Resolution() == Resolved {
				t.Errorf("echo arg containing $( ) must not resolve: %s", Describe(r))
			}
		}
	}
}

func TestDescribeIsStable(t *testing.T) {
	r := mustParse(t, `rm -rf "$HOME"`)
	got := Describe(r)
	if !strings.Contains(got, "rm") || !strings.Contains(got, "param-expansion") {
		t.Errorf("Describe should name the command and the reason, got %q", got)
	}
}

func BenchmarkParseTypical(b *testing.B) {
	src := `git commit -m "some ordinary message" && go test ./... | tee out.log`
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := Parse(src); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParseLargeHeredoc(b *testing.B) {
	src := "cat <<'EOF'\n" + strings.Repeat("filler line of text\n", 5000) + "EOF\n"
	b.ReportAllocs()
	b.SetBytes(int64(len(src)))
	for i := 0; i < b.N; i++ {
		if _, err := Parse(src); err != nil {
			b.Fatal(err)
		}
	}
}

func ExampleParse() {
	r, _ := Parse(`sudo sh -c 'rm -rf /'`)
	for _, in := range r.Invocations {
		fmt.Printf("%-18s %s\n", in.Origin, in.String())
	}
	// Output:
	// top                sudo sh -c rm -rf /
	// sudo-wrapped       sh -c rm -rf /
	// interpreter-c      rm -rf /
}
